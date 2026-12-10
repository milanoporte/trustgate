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
import time
import unittest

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
            app.log_usage(key_id, "/api/scan", 202, 5, "ok")
        self.assertGreaterEqual(app.key_calls_today(key_id), app.MAX_CALLS_PER_KEY)

    def test_failed_calls_do_not_consume_quota(self):
        key_id, _ = app.create_key("tester")
        for _ in range(app.MAX_CALLS_PER_KEY):
            app.log_usage(key_id, "/api/scan", 500, 5, "boom")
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


if __name__ == "__main__":
    unittest.main(verbosity=2)