#!/usr/bin/env python3
"""Tests for TrustGate's chain-output parser, validation, keys and caching.

Pure Python: no network and no fixtures. The parser is the boundary facing both
the genlayer CLI's loose output format and a caller's JSON, so it is the part
that earns tests. Cache and quota behaviour are pinned too, because both are
easy to break silently.

Run: python tests/test_trustgate.py
"""

import os
import sys
import tempfile
import threading
import time
import unittest
import contextlib
import json

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import app  # noqa: E402


class ParserTests(unittest.TestCase):
    def test_lowercase_bools(self):
        self.assertEqual(
            app._result_payload("Result:\n{\n  has_policy: false,\n  total_scans: 2\n}\n"),
            {"has_policy": False, "total_scans": 2},
        )

    def test_single_quoted_strings_and_nesting(self):
        payload = app._result_payload(
            "Result:\n{'owner': '0xABC', 'nested': {'a': [1, 2]}, 'ok': true}\n"
            "- Calling method get_stats..."
        )
        self.assertEqual(payload["owner"], "0xABC")
        self.assertEqual(payload["nested"], {"a": [1, 2]})
        self.assertTrue(payload["ok"])

    def test_trailing_cli_chatter_is_ignored(self):
        raw = (
            "Result:\n"
            "{\n  min_pass_score: 60,\n  score_tolerance: 15\n}\n\n\n"
            "[genlayer-js] initializeConsensusSmartContract() is deprecated\n"
            "- Calling method get_config on contract at 0xdead...\n"
        )
        self.assertEqual(app._result_payload(raw), {"min_pass_score": 60, "score_tolerance": 15})

    def test_scalars(self):
        self.assertIs(app._result_payload("Result:\ntrue\n"), True)
        self.assertIs(app._result_payload("Result:\nfalse\n"), False)
        self.assertEqual(app._result_payload("Result:\n42\n"), 42)
        self.assertEqual(app._result_payload("Result:\nunknown\n"), "unknown")

    def test_no_result_banner(self):
        self.assertIsNone(app._result_payload("Error: something broke"))

    def test_scalar_skips_cli_chatter(self):
        raw = "Result:\ntrue\n\n\n[genlayer-js] initializeConsensusSmartContract() is deprecated\n- Calling method is_trusted on contract at 0xdead...\n"
        self.assertIs(app._result_payload(raw), True)

    def test_string_with_brace_inside(self):
        payload = app._result_payload(
            "Result:\n{\n  summary: 'he said {\"x\": 1} loudly',\n  score: 7\n}\n"
        )
        self.assertEqual(payload["summary"], 'he said {"x": 1} loudly')
        self.assertEqual(payload["score"], 7)

    def test_float_score(self):
        self.assertEqual(app._result_payload("Result:\n{\n  score: 82.5\n}\n")["score"], 82.5)

    def test_bracketed_notice_is_not_mistaken_for_value(self):
        # a later "[genlayer-js]" line must never be parsed as the result
        raw = "Result:\ntrue\n[genlayer-js] deprecated\n"
        self.assertIs(app._result_payload(raw), True)

    def test_malformed_object_does_not_hang(self):
        # An unexpected delimiter used to leave the cursor unmoved and recurse
        # forever; this must terminate (and simply fail to parse).
        import threading

        cases = ["Result:\n{,}\n", "Result:\n{:1}\n", "Result:\n[[[[]]]]\n"]
        for case in cases:
            done = threading.Event()

            def run(text=case):
                app._result_payload(text)
                done.set()

            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.assertTrue(done.wait(5), f"parser hung on {case!r}")

    def test_deep_nesting_is_rejected(self):
        deep = "Result:\n" + "[" * 60 + "]" * 60 + "\n"
        self.assertIsNone(app._result_payload(deep))


class ValidationTests(unittest.TestCase):
    def test_require_text_rejects_empty(self):
        with self.assertRaises(ValueError):
            app.require_text("   ", "content", 100)

    def test_require_text_rejects_long(self):
        with self.assertRaises(ValueError):
            app.require_text("x" * 11, "content", 10)

    def test_require_text_rejects_non_string(self):
        with self.assertRaises(ValueError):
            app.require_text(["a"], "content", 10)

    def test_require_text_trims(self):
        self.assertEqual(app.require_text("  hi  ", "content", 10), "hi")

    def test_slug_shape(self):
        self.assertRegex(app.slug("scan"), r"^scan-[0-9a-f]{10}$")


class KeyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        app.DB_PATH = os.path.join(self.tmp, "t.db")
        app.init_db()

    def test_create_and_lookup(self):
        key_id, raw = app.create_key("tester")
        self.assertTrue(raw.startswith("tg_"))
        found = app.lookup_key(raw)
        self.assertIsNotNone(found)
        self.assertEqual(found["id"], key_id)

    def test_unknown_key_rejected(self):
        self.assertIsNone(app.lookup_key("tg_nope"))

    def test_stored_hash_is_not_the_key(self):
        key_id, raw = app.create_key("tester")
        with app.db() as conn:
            row = conn.execute("SELECT hash FROM keys WHERE id = ?", (key_id,)).fetchone()
        self.assertNotEqual(row["hash"], raw)
        self.assertEqual(len(row["hash"]), 64)

    def test_revoked_key_rejected(self):
        key_id, raw = app.create_key("tester")
        with app.db() as conn:
            conn.execute("UPDATE keys SET revoked = 1 WHERE id = ?", (key_id,))
        self.assertIsNone(app.lookup_key(raw))

    def test_active_key_cap(self):
        original = app.MAX_ACTIVE_KEYS
        app.MAX_ACTIVE_KEYS = 2
        try:
            app.create_key("a")
            app.create_key("b")
            with self.assertRaises(ValueError):
                app.create_key("c")
        finally:
            app.MAX_ACTIVE_KEYS = original

    def test_daily_quota_counts_recent_successes(self):
        key_id, _ = app.create_key("tester")
        for _ in range(app.MAX_CALLS_PER_KEY):
            app.log_usage(key_id, "/api/scan", 202, 5, "ok", metered=True)
        self.assertGreaterEqual(app.key_calls_today(key_id), app.MAX_CALLS_PER_KEY)

    def test_failed_calls_do_not_consume_quota(self):
        key_id, _ = app.create_key("tester")
        for _ in range(app.MAX_CALLS_PER_KEY):
            app.log_usage(key_id, "/api/scan", 500, 5, "boom", metered=True)
        self.assertEqual(app.key_calls_today(key_id), 0)

    def test_unmetered_calls_do_not_consume_quota(self):
        # Polling a job and related reads are logged but never metered.
        key_id, _ = app.create_key("tester")
        for _ in range(app.MAX_CALLS_PER_KEY + 50):
            app.log_usage(key_id, "/api/jobs/x", 200, 2, "poll", metered=False)
        self.assertEqual(app.key_calls_today(key_id), 0)

    def test_key_list_is_scoped_to_one_key(self):
        mine, _ = app.create_key("mine")
        app.create_key("theirs")
        rows = app.key_list(mine)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["id"], mine)

    def test_usage_is_scoped_to_one_key(self):
        mine, _ = app.create_key("mine")
        theirs, _ = app.create_key("theirs")
        app.log_usage(theirs, "/api/scan", 202, 5, "other")
        app.log_usage(mine, "/api/audit", 202, 7, "mine")
        rows = app.recent_usage(10, mine)
        self.assertEqual([r["endpoint"] for r in rows], ["/api/audit"])


class QuotaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        app.DB_PATH = os.path.join(self.tmp, "t.db")
        app.init_db()
        app.QUOTA_USED.clear()
        app.QUOTA_INFLIGHT.clear()
        self.key_id, _ = app.create_key("quota")

    def tearDown(self):
        app.QUOTA_USED.clear()
        app.QUOTA_INFLIGHT.clear()

    def _one_request(self, status=202, day=None):
        # Mirror the real dispatch ordering exactly: reserve -> handler ->
        # settle(success) -> log a metered usage row stamped with the token's
        # start time. `day` rewrites the token's day so a test can simulate a
        # request that started before midnight.
        token = app.reserve_call(self.key_id)
        if token is None:
            return False
        if day is not None:
            token = (self.key_id, day, token[2])
        ok = status < 400
        app.settle_call(token, success=ok)
        app.log_usage(self.key_id, "/api/scan", status, 5, "ok", metered=True,
                      created_at=token[2])
        return True

    def test_full_quota_is_available(self):
        for i in range(app.MAX_CALLS_PER_KEY):
            self.assertTrue(self._one_request(), f"call {i + 1} was wrongly rejected")
        self.assertFalse(self._one_request(), "the call past the cap must be rejected")

    def test_rejected_request_does_not_consume_quota(self):
        token = app.reserve_call(self.key_id)
        app.settle_call(token, success=False)
        self.assertEqual(app.QUOTA_USED.get(app._today(), {}).get(self.key_id, 0), 0)

    def test_failed_usage_row_does_not_count(self):
        app.log_usage(self.key_id, "/api/scan", 500, 5, "boom", metered=True)
        app.log_usage(self.key_id, "/api/scan", 400, 5, "bad", metered=True)
        self.assertEqual(app.key_calls_today(self.key_id), 0)

    def test_rejection_boundary_concurrent_real_path(self):
        original = app.MAX_CALLS_PER_KEY
        app.MAX_CALLS_PER_KEY = 10
        try:
            for _ in range(9):
                self._one_request()
            granted = []
            lock = threading.Lock()

            def attempt():
                ok = self._one_request()
                with lock:
                    granted.append(ok)

            threads = [threading.Thread(target=attempt) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(sum(1 for g in granted if g), 1,
                             "exactly one of the racing requests may pass the boundary")
        finally:
            app.MAX_CALLS_PER_KEY = original

    def test_polling_does_not_reserve_quota(self):
        self.assertTrue(app.ROUTES.get(("POST", "/api/scan"))[2])
        self.assertTrue(app.ROUTES.get(("POST", "/api/audit"))[2])
        self.assertFalse(app.ROUTES.get(("GET", "/api/usage"))[2])
        self.assertFalse(app.ROUTES.get(("GET", "/api/keys"))[2])
        self.assertFalse(app.ROUTES.get(("GET", "/api/code"))[2])

    def test_public_routes_are_never_metered(self):
        # /api/stats, /api/health, /api/agent and POST /api/keys have no key, so
        # they can never own a quota unit. Registering them with the default
        # quota=True wrote metered=1 rows with key_id NULL into the ledger.
        for route in (("GET", "/api/stats"), ("GET", "/api/health"),
                      ("GET", "/api/agent"), ("POST", "/api/keys")):
            entry = app.ROUTES.get(route)
            self.assertIsNotNone(entry, route)
            self.assertFalse(entry[2], f"{route} must not be quota-metered")
        self.assertEqual(app.key_calls_today("nobody"), 0)

    def test_concurrent_reservations_cannot_exceed_cap(self):
        original = app.MAX_CALLS_PER_KEY
        app.MAX_CALLS_PER_KEY = 5
        granted = []
        lock = threading.Lock()

        def try_reserve():
            ok = app.reserve_call(self.key_id) is not None
            with lock:
                granted.append(ok)

        threads = [threading.Thread(target=try_reserve) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        app.MAX_CALLS_PER_KEY = original
        self.assertEqual(sum(1 for g in granted if g), 5)

    def test_midnight_rollover_does_not_free_today_slot(self):
        # A request that reserves BEFORE midnight and fails AFTER it must not
        # decrement TODAY's counter. Simulate the old day explicitly.
        today = app._today()
        yesterday = today - 1
        original = app.MAX_CALLS_PER_KEY
        app.MAX_CALLS_PER_KEY = 10
        try:
            token = app.reserve_call(self.key_id)          # reservation on today
            stale = (self.key_id, yesterday, token[2])      # started yesterday
            app.QUOTA_USED.setdefault(yesterday, {})[self.key_id] = 1
            # Fill today to the cap with direct admissions.
            app.QUOTA_USED.setdefault(today, {})[self.key_id] = 10
            # The stale request fails: settling it must touch YESTERDAY, not today.
            app.settle_call(stale, success=False)
            self.assertEqual(app.QUOTA_USED[today][self.key_id], 10,
                             "a yesterday failure must not free a today slot")
            self.assertIsNone(app.reserve_call(self.key_id),
                              "today is at the cap and must stay at the cap")
        finally:
            app.MAX_CALLS_PER_KEY = original
            app.settle_call(token, success=True)

    def test_late_success_cannot_push_today_over_cap(self):
        # The bug the supervisor found: a success crossing midnight must not be
        # ADDED to today's bucket, which was never checked for capacity.
        today = app._today()
        yesterday = today - 1
        original = app.MAX_CALLS_PER_KEY
        app.MAX_CALLS_PER_KEY = 10
        try:
            app.QUOTA_USED.setdefault(today, {})[self.key_id] = 10   # today full
            app.QUOTA_USED.setdefault(yesterday, {})[self.key_id] = 4
            app.settle_call((self.key_id, yesterday, yesterday * 86400 + 60),
                            success=True)
            self.assertEqual(app.QUOTA_USED[today][self.key_id], 10,
                             "a late success must not push today past the cap")
            self.assertEqual(app.QUOTA_USED[yesterday][self.key_id], 4,
                             "the unit stays counted on the day it started")
        finally:
            app.MAX_CALLS_PER_KEY = original

    def test_inflight_reservation_survives_day_prune(self):
        # The race the supervisor found: pruning yesterday's bucket while a
        # reservation from yesterday is still running re-seeds that day from the
        # DB as zero and admits a second request past the cap. A bucket with an
        # in-flight reservation must not be pruned.
        today = app._today()
        yesterday = today - 1
        app.QUOTA_USED.clear()
        app.QUOTA_INFLIGHT.clear()
        app.QUOTA_USED[yesterday] = {self.key_id: 1}
        app.QUOTA_INFLIGHT[yesterday] = 1          # one request still running
        with app.QUOTA_LOCK:
            app._quota_prune(today)
        self.assertIn(yesterday, app.QUOTA_USED,
                      "a bucket with an in-flight reservation must survive the prune")
        self.assertEqual(app.QUOTA_USED[yesterday][self.key_id], 1)
        # Once it settles, the bucket may go.
        app.settle_call((self.key_id, yesterday, yesterday * 86400 + 60), success=True)
        with app.QUOTA_LOCK:
            app._quota_prune(today)
        self.assertNotIn(yesterday, app.QUOTA_USED)

    def test_prune_keeps_the_clock_inside_the_lock(self):
        # reserve_call must read the clock under QUOTA_LOCK; otherwise a caller
        # can decide admission for a day that has already ended.
        original_time = app.time.time
        calls = []

        def spy():
            # If the clock is read outside the lock, the lock is not held here.
            calls.append(app.QUOTA_LOCK.locked())
            return original_time()

        app.time.time = spy
        try:
            app.QUOTA_USED.clear()
            app.QUOTA_INFLIGHT.clear()
            app.reserve_call(self.key_id)
        finally:
            app.time.time = original_time
        self.assertTrue(calls, "reserve_call must read the clock")
        self.assertTrue(all(calls), "the clock must be read while QUOTA_LOCK is held")

    def test_durable_row_lands_on_the_day_the_request_started(self):
        # Reserve + settle + log with the token's start time: a request that
        # started yesterday must be counted by yesterday's seed and not today's,
        # so seeding a new day agrees with the admission decision that admitted it.
        yesterday = app._today() - 1
        started = yesterday * 86400 + 3600
        app.settle_call((self.key_id, yesterday, started), success=True)
        app.log_usage(self.key_id, "/api/scan", 202, 5, "ok", metered=True,
                      created_at=started)
        self.assertEqual(app.key_calls_today(self.key_id), 0,
                         "yesterday's success must not count toward today")
        self.assertEqual(app._quota_seed_count(self.key_id, yesterday), 1)
        app.QUOTA_USED.clear()
        with app.QUOTA_LOCK:
            app._quota_seed(self.key_id, yesterday)
            app._quota_seed(self.key_id, app._today())
        self.assertEqual(app.QUOTA_USED[yesterday][self.key_id], 1)
        self.assertEqual(app.QUOTA_USED[app._today()][self.key_id], 0)


class KeyCapConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        app.DB_PATH = os.path.join(self.tmp, "cap.db")
        app.init_db()

    def test_concurrent_key_creation_does_not_overshoot(self):
        # Race the last free slot: with cap 2 and 0 active, 10 concurrent
        # creators must end with exactly 2 active keys, not more.
        original = app.MAX_ACTIVE_KEYS
        app.MAX_ACTIVE_KEYS = 2
        created = []
        errors = []
        lock = threading.Lock()

        def make():
            try:
                kid, _ = app.create_key("racer")
                with lock:
                    created.append(kid)
            except ValueError:
                with lock:
                    errors.append(1)

        threads = [threading.Thread(target=make) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        app.MAX_ACTIVE_KEYS = original
        with app.db() as conn:
            active = conn.execute("SELECT COUNT(*) AS n FROM keys WHERE revoked = 0").fetchone()["n"]
        self.assertEqual(active, 2, f"cap overshot: {active} active keys")
        self.assertEqual(len(created), 2)


class JobLimitTests(unittest.TestCase):
    def test_slots_cap_concurrency_and_recover(self):
        release = threading.Event()
        started = []

        def work():
            started.append(1)
            release.wait(5)
            return {"ok": True}

        slots = app.MAX_CONCURRENT_JOBS
        for _ in range(slots):
            jid = app.new_job("scan", {})
            self.assertTrue(app.run_job(jid, work))

        # All slots are held: one more must be refused, not silently queued.
        overflow = app.new_job("scan", {})
        self.assertFalse(app.run_job(overflow, work))
        self.assertEqual(app.job_get(overflow)["state"], "error")

        # Releasing the workers must free the semaphore again.
        release.set()
        deadline = time.time() + 5
        accepted = False
        while time.time() < deadline:
            retry = app.new_job("scan", {})
            if app.run_job(retry, lambda: {"ok": True}):
                accepted = True
                break
            time.sleep(0.1)
        self.assertTrue(accepted, "semaphore never recovered")

    def test_thread_start_failure_releases_slot(self):
        # If Thread.start() raises, the worker never runs, so run_job itself must
        # give the semaphore slot back and mark the job terminal.
        real_start = threading.Thread.start

        def boom(self):
            raise RuntimeError("cannot start")

        available_before = app.JOB_SLOTS._value
        threading.Thread.start = boom
        try:
            slots = app.MAX_CONCURRENT_JOBS
            for _ in range(slots):
                jid = app.new_job("scan", {})
                self.assertFalse(app.run_job(jid, lambda: {"ok": True}))
                self.assertEqual(app.job_get(jid)["state"], "error")
        finally:
            threading.Thread.start = real_start
        self.assertEqual(app.JOB_SLOTS._value, available_before)


class CacheTests(unittest.TestCase):
    def setUp(self):
        app.cache_drop("stats", "agent:0xabc")
        app.CACHE_TTL = 1

    def test_cache_roundtrip(self):
        app.cache_put("stats", {"total": 3})
        self.assertEqual(app.cache_get("stats"), {"total": 3})

    def test_cache_expires(self):
        app.cache_put("stats", {"total": 3})
        time.sleep(1.1)
        self.assertIsNone(app.cache_get("stats"))

    def test_cache_drop(self):
        app.cache_put("agent:0xabc", {"r": 1})
        app.cache_drop("agent:0xabc")
        self.assertIsNone(app.cache_get("agent:0xabc"))


class KeyThrottleTests(unittest.TestCase):
    def setUp(self):
        app.KEY_ISSUED.clear()

    def tearDown(self):
        app.KEY_ISSUED.clear()

    def test_allows_up_to_limit(self):
        for _ in range(app.KEY_ISSUED_PER_IP):
            allowed, _retry = app.key_issue_allowed("10.0.0.1")
            self.assertTrue(allowed)

    def test_blocks_past_limit(self):
        for _ in range(app.KEY_ISSUED_PER_IP):
            app.key_issue_allowed("10.0.0.1")
        allowed, retry = app.key_issue_allowed("10.0.0.1")
        self.assertFalse(allowed)
        self.assertGreater(retry, 0)

    def test_limit_is_per_ip(self):
        for _ in range(app.KEY_ISSUED_PER_IP):
            app.key_issue_allowed("10.0.0.1")
        allowed, _retry = app.key_issue_allowed("10.0.0.2")
        self.assertTrue(allowed)

    def test_window_expiry_frees_the_slot(self):
        original = app.KEY_ISSUED_WINDOW
        app.KEY_ISSUED_WINDOW = 0
        try:
            for _ in range(app.KEY_ISSUED_PER_IP):
                app.key_issue_allowed("10.0.0.3")
            allowed, _retry = app.key_issue_allowed("10.0.0.3")
            self.assertTrue(allowed)
        finally:
            app.KEY_ISSUED_WINDOW = original


SIGNER = "0xb1a4d9ff24d72c5df4ff73df6b1b829e4557576a"
OTHER_AGENT = "0x9dc0c493e896fe6c27d83607b96dd2fc1b45b388"
TX = "0x" + "ab" * 32


class FakeChain:
    """Scripted replacement for chain_call/chain_write."""

    def __init__(self, calls=None, writes=None):
        self.calls = calls or {}
        self.writes = list(writes or [])
        self.seen = []
        self.written = []

    def chain_call(self, contract, method, args):
        key = (method, tuple(str(a) for a in args))
        self.seen.append(key)
        if key not in self.calls:
            raise app.ChainError(f"no fake for {method} {args}")
        return self.calls[key]

    def chain_write(self, contract, method, args, attempts=3):
        self.written.append((method, list(args)))
        if self.writes:
            return self.writes.pop(0)
        return {"status": "accepted", "consensus": "ACCEPTED", "tx_hash": TX, "detail": ""}


@contextlib.contextmanager
def fake_chain(calls=None, writes=None):
    fake = FakeChain(calls, writes)
    saved_call, saved_write = app.chain_call, app.chain_write
    app.chain_call, app.chain_write = fake.chain_call, fake.chain_write
    try:
        yield fake
    finally:
        app.chain_call, app.chain_write = saved_call, saved_write


@contextlib.contextmanager
def fake_signer(address=SIGNER):
    saved = app.signer_address
    app.signer_address = lambda: address
    try:
        yield
    finally:
        app.signer_address = saved


class ChainWriteTests(unittest.TestCase):
    """A write reports what happened to it, and is never sent twice blindly."""

    def setUp(self):
        self.saved_cli = app._run_cli
        self.saved_log_dir = app.WRITE_LOG_DIR
        self.log_dir = tempfile.mkdtemp(prefix="tg-writes-")
        app.WRITE_LOG_DIR = self.log_dir
        self.calls = []

    def tearDown(self):
        app._run_cli = self.saved_cli
        app.WRITE_LOG_DIR = self.saved_log_dir
        for name in os.listdir(self.log_dir):
            try:
                os.unlink(os.path.join(self.log_dir, name))
            except OSError:
                pass
        try:
            os.rmdir(self.log_dir)
        except OSError:
            pass

    def script(self, outputs):
        queue = list(outputs)

        def fake_cli(argv, timeout=600, attempts=1):
            self.calls.append((argv, attempts))
            return 0, queue.pop(0) if len(queue) > 1 else queue[0]

        app._run_cli = fake_cli

    def test_accepted_carries_the_tx_hash(self):
        self.script([f"Write Transaction Hash:\n{TX}\n\nConsensus Status:\nACCEPTED\n"])
        result = app.chain_write("0xc", "submit_audit", ["a"])
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(result["tx_hash"], TX)
        self.assertEqual(self.calls[0][1], 1)

    def test_execution_error_is_not_a_success(self):
        # The CLI says ACCEPTED about the transaction and ERROR about the call;
        # treating the first word as success is exactly the reported bug.
        self.script([
            f"Write Transaction Hash:\n{TX}\n"
            "Error: Write " + TX + " transaction was decided as ACCEPTED; "
            "leader execution result: FINISHED_WITH_ERROR.\n"
        ])
        result = app.chain_write("0xc", "submit_audit", ["a"])
        self.assertEqual(result["status"], "reverted")
        self.assertEqual(len(self.calls), 1, "a reverted write must not be resent")

    def test_undetermined_is_reported_as_undetermined(self):
        self.script([f"Write Transaction Hash:\n{TX}\n\nConsensus Status:\nUNDETERMINED\n"])
        result = app.chain_write("0xc", "submit_audit", ["a"])
        self.assertEqual(result["status"], "undetermined")
        self.assertEqual(len(self.calls), 1)

    def test_a_refused_write_is_not_called_unsent(self):
        # The CLI refused the write, but "refused" is still text, not proof that
        # nothing was broadcast. It stays unknown and is never sent again.
        self.script(["Error: invalid contract address 0xc\n"])
        result = app.chain_write("0xc", "submit_audit", ["a"])
        self.assertEqual(result["status"], "unknown")
        self.assertNotEqual(result["consensus"], "NOT_SENT")
        self.assertEqual(len(self.calls), 1, "a write is sent exactly once")

    def test_an_unreadable_chain_id_is_not_called_unsent(self):
        # This message can appear late, after the transaction was broadcast, so
        # it proves nothing. It must stay "unknown" and be settled by reading.
        self.script(["Error: Unable to read the Studio chain id from https://studio.genlayer.com/api\n"])
        result = app.chain_write("0xc", "submit_audit", ["a"])
        self.assertEqual(result["status"], "unknown")
        self.assertNotEqual(result["consensus"], "NOT_SENT")
        self.assertEqual(len(self.calls), 1)

    def test_a_truncated_timeout_is_not_called_unsent(self):
        # The reported bug: a hash was printed but the tail was truncated, so
        # all that is left is a timeout line. That is not proof of anything.
        self.script(["Error: timed out while waiting for the receipt\n"])
        result = app.chain_write("0xc", "submit_audit", ["a"])
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["consensus"], "UNKNOWN")
        self.assertEqual(len(self.calls), 1, "the write is not replayed")

    def test_a_submitted_tx_is_never_resent(self):
        self.script([f"Write Transaction Hash:\n{TX}\n\nETIMEDOUT while waiting\n"])
        result = app.chain_write("0xc", "submit_audit", ["a"])
        self.assertEqual(len(self.calls), 1, "the tx hash proves the write exists")
        self.assertIn(result["status"], ("undetermined", "accepted"))

    def test_every_write_keeps_its_full_output(self):
        self.script([f"Write Transaction Hash:\n{TX}\n\nETIMEDOUT\n"])
        result = app.chain_write("0xc", "submit_audit", ["a"])
        self.assertTrue(result["log"], "the CLI output is stored on disk")
        try:
            with open(result["log"], encoding="utf-8") as handle:
                saved = handle.read()
        finally:
            os.unlink(result["log"])
        self.assertIn(TX, saved, "the hash survives even when the status is unclear")


class RunCliTests(unittest.TestCase):
    """The CLI wrapper must not lose a hash and must not re-run a write."""

    def setUp(self):
        self.saved_run = app.subprocess.run
        self.runs = 0

    def tearDown(self):
        app.subprocess.run = self.saved_run

    def stub(self, text):
        class Proc:
            returncode = 1
            stdout = text.encode()
            stderr = b""

        def fake_run(*_args, **_kwargs):
            self.runs += 1
            return Proc()

        app.subprocess.run = fake_run

    def test_the_whole_output_is_returned(self):
        self.stub(f"Write Transaction Hash:\n{TX}\nError: timed out\n")
        _code, out = app._run_cli(["genlayer", "write", "0xc", "m"], attempts=1)
        self.assertIn(TX, out, "a truncated tail would hide the hash")
        self.assertEqual(self.runs, 1)

    def test_a_hashed_output_is_never_rerun(self):
        self.stub(f"Write Transaction Hash:\n{TX}\nETIMEDOUT\n")
        app._run_cli(["genlayer", "write", "0xc", "m"], attempts=5)
        self.assertEqual(self.runs, 1, "a hash means a transaction exists")


class SettleTests(unittest.TestCase):
    """An inconclusive write is settled by reading, never by sending again."""

    def setUp(self):
        self.saved = app.WRITE_SETTLE
        app.WRITE_SETTLE = 0

    def tearDown(self):
        app.WRITE_SETTLE = self.saved

    def test_a_landed_write_is_reported_as_landed(self):
        landed, settled = app.settle_write({"status": "unknown"}, lambda: True, "scan_text")
        self.assertTrue(landed)
        self.assertEqual(settled, "landed")

    def test_a_reverted_write_is_only_landed_when_the_read_matches(self):
        # A revert says the transaction was refused, not that the caller's request
        # has no answer: the contract refuses a write whose id already holds the
        # same result. The read decides, so a revert never becomes a success on
        # its own, and never gets a waiting loop either.
        landed, settled = app.settle_write({"status": "reverted"}, lambda: False, "scan_text")
        self.assertFalse(landed)
        self.assertEqual(settled, "unsettled")
        landed, settled = app.settle_write({"status": "reverted"}, lambda: True, "scan_text")
        self.assertTrue(landed)
        self.assertEqual(settled, "landed")

    def test_a_not_waiting_write_is_never_a_landing(self):
        # No read confirms the write: the settler must not invent a landing.
        landed, settled = app.settle_write({"status": "unknown"}, lambda: False, "scan_text")
        self.assertFalse(landed)
        self.assertEqual(settled, "unsettled")

    def test_a_failing_read_does_not_become_a_landing(self):
        def boom():
            raise app.ChainError("rpc down")

        landed, settled = app.settle_write({"status": "undetermined"}, boom, "scan_text")
        self.assertFalse(landed)
        self.assertEqual(settled, "unsettled")


class LabelTests(unittest.TestCase):
    def test_numbered_lines_become_the_checklist(self):
        self.assertEqual(
            app.derive_labels("1) names the risk\n2) explains the consequence"),
            ["names the risk", "explains the consequence"],
        )

    def test_a_single_item_falls_back_to_the_whole_text(self):
        self.assertEqual(app.derive_labels("no API invented"), ["no API invented"])

    def test_too_many_items_fall_back_to_the_whole_text(self):
        text = "\n".join(f"- item {i}" for i in range(9))
        self.assertEqual(app.derive_labels(text), [app._squeeze(text)])

    def test_labels_are_squeezed_and_capped(self):
        label = app.derive_labels("- a" + " " * 5 + "b" + "x" * 300 + "\n- second")[0]
        self.assertNotIn("  ", label)
        self.assertLessEqual(len(label), app.MAX_LABEL)


class RecordVerifyTests(unittest.TestCase):
    def record(self, index=3, agent=OTHER_AGENT, labels=("a", "b")):
        return json.dumps(
            {
                "agent": agent,
                "audit_index": index,
                "score": 80,
                "criteria": [{"criterion": label, "met": True} for label in labels],
            }
        )

    def test_it_accepts_the_row_this_job_wrote(self):
        calls = {("get_audit", (OTHER_AGENT, "3")): self.record()}
        with fake_chain(calls):
            landed, record = app.verify_audit_record(OTHER_AGENT, 3, ["a", "b"])
        self.assertTrue(landed)
        self.assertEqual(record["audit_index"], 3)

    def test_it_rejects_another_index(self):
        calls = {("get_audit", (OTHER_AGENT, "4")): self.record(index=3)}
        with fake_chain(calls):
            landed, _record = app.verify_audit_record(OTHER_AGENT, 4, ["a", "b"])
        self.assertFalse(landed)

    def test_it_rejects_another_checklist(self):
        calls = {("get_audit", (OTHER_AGENT, "3")): self.record(labels=("x", "y"))}
        with fake_chain(calls):
            landed, _record = app.verify_audit_record(OTHER_AGENT, 3, ["a", "b"])
        self.assertFalse(landed)

    def test_it_rejects_another_agent(self):
        calls = {("get_audit", (OTHER_AGENT, "3")): self.record(agent=SIGNER)}
        with fake_chain(calls):
            landed, _record = app.verify_audit_record(OTHER_AGENT, 3, ["a", "b"])
        self.assertFalse(landed)


class WriterBindTests(unittest.TestCase):
    """Only the signing account is audited, and a write is never replayed."""

    def setUp(self):
        self.saved_settle = app.WRITE_SETTLE
        app.WRITE_SETTLE = 0

    def tearDown(self):
        app.WRITE_SETTLE = self.saved_settle

    def test_a_foreign_audit_target_is_refused_before_any_write(self):
        with fake_signer(SIGNER), fake_chain({}) as chain:
            with self.assertRaises(ValueError):
                app.do_audit(OTHER_AGENT, "task", "1) a\n2) b", "output", "[]")
        self.assertEqual(chain.written, [], "no chain call may be made")

    def test_the_signing_account_is_audited_and_verified(self):
        state = {"get_agent": {"registered": True, "audits": 2}}
        record = json.dumps(
            {
                "agent": SIGNER,
                "audit_index": 3,
                "criteria": [{"criterion": "a", "met": True}, {"criterion": "b", "met": True}],
            }
        )
        calls = {
            ("get_agent", (SIGNER,)): state["get_agent"],
            ("get_audit", (SIGNER, "3")): record,
        }
        with fake_signer(SIGNER), fake_chain(calls) as chain:
            result = app.do_audit(SIGNER, "task", "1) a\n2) b", "output", "[]")
        self.assertEqual(result["status"], "done")
        self.assertTrue(result["verified"])
        self.assertEqual(result["audit_index"], 3)
        self.assertEqual([w[0] for w in chain.written], ["submit_audit"])

    def test_an_unverified_audit_is_reported_as_undetermined(self):
        calls = {("get_agent", (SIGNER,)): {"registered": True, "audits": 2}}
        writes = [{"status": "undetermined", "consensus": "UNDETERMINED", "tx_hash": TX, "detail": ""}]
        # get_audit is not scripted, so the read raises: it must not be reported.
        with fake_signer(SIGNER), fake_chain(calls, writes) as chain:
            try:
                result = app.do_audit(SIGNER, "task", "1) a\n2) b", "output", "[]")
            except app.ChainError:
                result = None
        if result is not None:
            self.assertEqual(result["status"], "undetermined")
            self.assertNotIn("record", result)
        self.assertEqual([w[0] for w in chain.written], ["submit_audit"])

    def test_a_scan_is_only_reported_when_the_digest_matches(self):
        calls = {("verdict_matches", ("scan-1", "hello")): False}
        writes = [{"status": "undetermined", "consensus": "UNDETERMINED", "tx_hash": TX, "detail": ""}]
        with fake_chain(calls, writes) as chain:
            result = app.do_scan("hello", "scan-1")
        self.assertEqual(result["status"], "undetermined")
        self.assertNotIn("scan", result)
        self.assertEqual(len(chain.written), 1, "the write is not replayed")

    def test_a_revert_on_already_stored_bytes_is_accepted(self):
        calls = {("verdict_matches", ("scan-1", "hello")): True, ("is_safe", ("scan-1",)): True,
                 ("get_verdict", ("scan-1",)): '{"risk_level": "safe"}'}
        writes = [{"status": "reverted", "consensus": "REJECTED", "tx_hash": "", "detail": "bound"}]
        with fake_chain(calls, writes):
            result = app.do_scan("hello", "scan-1")
        self.assertEqual(result["status"], "done")
        self.assertTrue(result["verified"])

    def test_a_refused_scan_is_reported_as_undetermined_not_as_unsent(self):
        # A refused write is not proof that nothing was broadcast, so the caller
        # gets uncertainty and no verdict -- never "please retry".
        calls = {("verdict_matches", ("scan-1", "hello")): False}
        writes = [{"status": "unknown", "consensus": "UNKNOWN", "tx_hash": "",
                   "detail": "Error: invalid contract address"}]
        with fake_chain(calls, writes):
            result = app.do_scan("hello", "scan-1")
        self.assertEqual(result["status"], "undetermined")
        self.assertNotIn("is_safe", result)
        self.assertIn("not verified", result["reason"])

    def test_a_late_landing_is_reported_as_done(self):        # The immediate read misses and a later one sees the record: the write
        # did land, so the honest answer is "done", not "undetermined".
        saved_call = app.chain_call
        seen = {"matches": 0}

        def fake_call(contract, method, args):
            if method == "verdict_matches":
                seen["matches"] += 1
                return seen["matches"] > 1
            if method == "is_safe":
                return True
            return '{"risk_level": "safe"}'

        app.chain_call = fake_call
        saved_settle, saved_poll = app.WRITE_SETTLE, app.WRITE_POLL
        app.WRITE_SETTLE, app.WRITE_POLL = 5, 0.01
        writes = [{"status": "unknown", "consensus": "UNKNOWN", "tx_hash": "", "detail": "timed out"}]
        try:
            with fake_chain({}, writes):
                app.chain_call = fake_call
                result = app.do_scan("hello", "scan-1")
        finally:
            app.chain_call = saved_call
            app.WRITE_SETTLE, app.WRITE_POLL = saved_settle, saved_poll
        self.assertEqual(result["status"], "done")
        self.assertTrue(result["verified"])


class ReconcileTests(unittest.TestCase):
    def test_an_audit_job_is_upgraded_by_reading_the_chain(self):
        record = json.dumps(
            {
                "agent": SIGNER,
                "audit_index": 4,
                "criteria": [{"criterion": "a", "met": True}, {"criterion": "b", "met": False}],
            }
        )
        calls = {
            ("get_audit", (SIGNER, "4")): record,
            ("get_agent", (SIGNER,)): {"registered": True, "audits": 4},
        }
        job = {
            "reconcile": {
                "kind": "audit",
                "agent": SIGNER,
                "expected_index": 4,
                "labels": ["a", "b"],
            }
        }
        with fake_chain(calls):
            result = app.reconcile_job(job)
        self.assertEqual(result["status"], "done")
        self.assertEqual(result["audit_index"], 4)

    def test_a_missing_record_keeps_the_job_undetermined(self):
        job = {
            "reconcile": {
                "kind": "audit",
                "agent": SIGNER,
                "expected_index": 4,
                "labels": ["a", "b"],
            }
        }
        with fake_chain({}):
            self.assertIsNone(app.reconcile_job(job))


if __name__ == "__main__":
    unittest.main(verbosity=2)