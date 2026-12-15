#!/usr/bin/env python3
"""TrustGate -- a small, dependency-free HTTP API in front of two GenLayer
Intelligent Contracts deployed on Studio testnet.

Why it exists: the contracts are useful primitives, but a developer cannot
"just use" a chain read from inside a normal backend. TrustGate gives them a
JSON API with API keys, usage accounting and a job model for the slow
consensus writes, plus a browser dashboard that reads the same state.

Design constraints (deliberate):
  * Python standard library only. No pip install, no virtualenv, no sudo.
  * Never holds a private key. Every chain action goes through the local
    `genlayer` CLI, which owns the account.
  * Writes are asynchronous: consensus takes tens of seconds, so the API
    returns a job id immediately and the caller polls.
  * Every request is logged with key id, endpoint, latency and outcome.

Run:
    python3 app.py --port 8099
"""

import argparse
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(HERE, "static")
DB_PATH = os.environ.get("TRUSTGATE_DB", os.path.join(HERE, "trustgate.db"))
GENLAYER = os.environ.get("GENLAYER_BIN", os.path.expanduser("~/.local/bin/genlayer"))

SCANNER = os.environ.get("SCANNER_ADDR", "0xc1c09fAf9646500eb3A078Bd445D5c564460D9b8")
AUDITOR = os.environ.get("AUDITOR_ADDR", "0x512A228D62674F6E9A74700eFe6DF600ebCb0ef2")

TRANSIENT = re.compile(
    r"fetch failed|ETIMEDOUT|ENETUNREACH|Unable to read the Studio chain id|"
    r"socket hang up|ECONNRESET|Unexpected token '<'|timed out",
    re.IGNORECASE,
)

# No text is treated as proof that a transaction was never created. Even a
# refused argument or a low balance can be printed by a run whose output lost the
# hash line, and calling that "not sent" is what invited a second broadcast. So a
# write with no hash is always "unknown" and is settled by reading the chain.

TX_HASH = re.compile(r"Write Transaction Hash:\s*(0x[0-9a-fA-F]{64})")

# Every write keeps its full, untouched CLI output on disk. The parsed status is
# a conclusion about that text, so the text itself has to survive the process.
WRITE_LOG_DIR = os.environ.get(
    "TRUSTGATE_WRITE_LOG", os.path.join(HERE, "logs", "writes"))
# How long a write with no observable outcome has to stay absent from the chain
# before it may be called "not landed" instead of "unknown".
WRITE_SETTLE = float(os.environ.get("TRUSTGATE_WRITE_SETTLE", "90"))
# How often the chain is read while waiting for a write to settle.
WRITE_POLL = float(os.environ.get("TRUSTGATE_WRITE_POLL", "4"))
REVERTED = re.compile(r"FINISHED_WITH_ERROR|leader execution result: ERROR", re.IGNORECASE)

MAX_CONTENT = 8000
MAX_TASK = 2000
MAX_CRITERIA = 4000
MAX_OUTPUT = 12000
MAX_JOBS = 400
MAX_ACTIVE_KEYS = 50
MAX_CALLS_PER_KEY = 200

# ---------------------------------------------------------------- chain calls

# Every CLI invocation -- reads and writes alike -- talks to the chain through
# one unlocked account. Cap the total number of concurrent CLI processes, not
# just the job workers, or unauthenticated read endpoints become a way to fan
# out consensus calls.
CLI_SLOTS = threading.BoundedSemaphore(4)


def _run_cli(argv, timeout=180, attempts=5):
    """Run the genlayer CLI, retrying only when nothing can have been sent.

    Two rules keep a write from being executed twice:

      * the caller decides the number of attempts -- every write passes
        ``attempts=1``, so this function can never re-run one;
      * the output is returned whole, never trimmed. A truncated tail can drop
        the ``Write Transaction Hash`` line and leave only a timeout message,
        which is how a submitted transaction used to look unsubmitted.
    """
    last = ""
    for attempt in range(attempts):
        try:
            with CLI_SLOTS:
                proc = subprocess.run(
                    argv, capture_output=True, timeout=timeout,
                    env={**os.environ, "NO_COLOR": "1", "CI": "1"},
                )
        except subprocess.TimeoutExpired:
            last = "cli timeout"
            time.sleep(3)
            continue

        out = (proc.stdout + b"\n" + proc.stderr).decode("utf-8", errors="replace")
        if TX_HASH.search(out):
            # A hash means a transaction exists. Re-running the command would
            # apply the same state change again, whatever else the text says.
            return proc.returncode, out
        if TRANSIENT.search(out) or "sim_getFeeConfig" in out:
            last = out
            if attempt + 1 >= attempts:
                break
            time.sleep(4 + attempt * 3)
            continue
        return proc.returncode, out
    return 1, last


def _parse_jsish(text):
    """Parse the CLI's python-ish/JS-ish value rendering.

    The CLI prints objects like ``{'a': 1, b: false, c: [1, 2]}``: keys may be
    unquoted, booleans are lowercase, strings may use either quote style. Neither
    json nor ast can read that, so this walks it with a tiny tokenizer.
    """
    position = 0
    length = len(text)

    def skip():
        nonlocal position
        while position < length and text[position] in " \t\r\n":
            position += 1

    def parse_string(quote):
        nonlocal position
        position += 1
        buf = []
        while position < length:
            char = text[position]
            if char == "\\" and position + 1 < length:
                buf.append(text[position + 1])
                position += 2
                continue
            if char == quote:
                position += 1
                return "".join(buf)
            buf.append(char)
            position += 1
        return "".join(buf)

    def parse_bare():
        nonlocal position
        start = position
        while position < length and text[position] not in ",:]}":
            position += 1
        if position == start:
            # An unexpected delimiter here (e.g. "{,}") would leave the cursor
            # unmoved and recurse forever. Consume it so parsing always advances.
            position += 1
            return ""
        raw = text[start:position].strip()
        if raw in ("true", "True"):
            return True
        if raw in ("false", "False"):
            return False
        if raw in ("null", "None", "undefined"):
            return None
        try:
            return int(raw)
        except Exception:
            pass
        try:
            return float(raw)
        except Exception:
            return raw

    def parse_value(depth=0):
        nonlocal position
        if depth > 40:
            # Deeply nested output is not something the CLI produces; refuse it
            # rather than risk blowing the recursion limit on hostile input.
            raise ValueError("nesting too deep")
        skip()
        if position >= length:
            raise ValueError("unexpected end")
        char = text[position]
        if char == "{":
            position += 1
            result = {}
            while True:
                skip()
                if position < length and text[position] == "}":
                    position += 1
                    return result
                if position < length and text[position] in "'\"":
                    key = parse_string(text[position])
                else:
                    start = position
                    while position < length and text[position] not in ":,}":
                        position += 1
                    key = text[start:position].strip()
                skip()
                if position < length and text[position] == ":":
                    position += 1
                result[key] = parse_value(depth + 1)
                skip()
                if position < length and text[position] == ",":
                    position += 1
        if char == "[":
            position += 1
            items = []
            while True:
                skip()
                if position < length and text[position] == "]":
                    position += 1
                    return items
                items.append(parse_value(depth + 1))
                skip()
                if position < length and text[position] == ",":
                    position += 1
        if char in "'\"":
            return parse_string(char)
        return parse_bare()

    return parse_value()


def _balanced_prefix(text):
    if not text or text[0] not in "{[":
        return None
    opening = text[0]
    closing = "}" if opening == "{" else "]"
    depth = 0
    in_string = False
    quote = ""
    escape = False
    for position, char in enumerate(text):
        if in_string:
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == quote:
                in_string = False
            continue
        if char in "'\"":
            in_string = True
            quote = char
        elif char == opening:
            depth += 1
        elif char == closing:
            depth -= 1
            if depth == 0:
                return text[:position + 1]
    return None


def _result_payload(out):
    """Pull the value after the CLI's `Result:` banner.

    The CLI prints the value, then chatter (genlayer-js notices, progress
    lines), so slice from the banner to the end of the first balanced value and
    parse that with the tolerant reader above.
    """
    index = out.find("Result:")
    if index < 0:
        return None
    body = out[index + len("Result:"):].strip()
    # Drop CLI chatter that precedes the value itself.
    while body.startswith(("✔", "-", "SUCCESS", "Warning", "Deprecation")):
        if "\n" not in body:
            return None
        body = body.split("\n", 1)[1].strip()

    # Only the value region right after the banner may be a structure; honestly
    # parsing a later bracketed notice such as "[genlayer-js]" would be a bug.
    head = body.lstrip()
    if head.startswith(("{", "[")):
        balanced = _balanced_prefix(head)
        if balanced is not None:
            try:
                return _parse_jsish(balanced)
            except Exception:
                pass

    # scalars: skip chatter lines (genlayer-js notices, `- Calling method ...`)
    for line in body.splitlines():
        candidate = line.strip()
        if not candidate:
            continue
        if candidate.startswith(("[", "-", "✔", "SUCCESS", "Warning", "Deprecation")):
            continue
        if candidate.lower() in ("true", "false"):
            return candidate.lower() == "true"
        if candidate.lower() == "null":
            return None
        if re.fullmatch(r"-?\d+", candidate):
            return int(candidate)
        if re.fullmatch(r"-?\d+\.\d+", candidate):
            return float(candidate)
        return candidate
    return None


def _argv(mode, contract, method, args):
    argv = [GENLAYER, mode, contract, method]
    if args:
        argv += ["--args"] + [str(a) for a in args]
    return argv


def chain_call(contract, method, args):
    argv = _argv("call", contract, method, args)
    code, out = _run_cli(argv, timeout=120)
    if code != 0 and "Result:" not in out:
        raise ChainError(out.strip()[-600:] or "call failed")
    return _result_payload(out)


def chain_write(contract, method, args):
    """Send one write, once, and report only what the output can prove.

    The transaction is never re-sent by this function, and no message is read as
    proof that nothing was broadcast: the CLI can print a timeout, an argument
    complaint or a chain-id failure after the transaction exists, and a truncated
    tail can remove the hash line that would have shown it. So the conclusions
    drawn here are deliberately narrow:

      * ``accepted``/``reverted``/``undetermined`` -- the output carried a hash,
        so the transaction exists and its status is read from that output;
      * ``unknown`` -- no hash, whatever else the text says. The caller settles
        this by reading chain state and must never send the write again.
    """
    argv = _argv("write", contract, method, args)
    started = time.time()
    code, out = _run_cli(argv, timeout=600, attempts=1)
    log = record_write(contract, method, code, out, started)

    tx_hash = TX_HASH.search(out)
    detail = out.strip()[-500:]
    common = {
        "tx_hash": tx_hash.group(1) if tx_hash else "",
        "detail": detail,
        "log": log,
        "elapsed": round(time.time() - started, 1),
    }

    if tx_hash:
        # A transaction exists. Whatever happens next, it must never be re-sent.
        if REVERTED.search(out):
            return {"status": "reverted", "consensus": "REJECTED", **common}
        if "UNDETERMINED" in out:
            return {"status": "undetermined", "consensus": "UNDETERMINED", **common}
        if "ACCEPTED" in out:
            return {"status": "accepted", "consensus": "ACCEPTED", **common}
        return {"status": "undetermined", "consensus": "UNKNOWN", **common}

    # No hash, whatever the text says (including a printed "UNDETERMINED"): the
    # write may be on chain. It is never called "not sent" and never re-sent; the
    # caller settles it by reading.
    return {"status": "unknown", "consensus": "UNKNOWN", **common}


def record_write(contract, method, code, out, started):
    """Persist the untouched CLI output for one write and return its path."""
    try:
        os.makedirs(WRITE_LOG_DIR, exist_ok=True)
        name = "%d-%d-%s.log" % (int(started), os.getpid(), uuid.uuid4().hex[:8])
        path = os.path.join(WRITE_LOG_DIR, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("contract: %s\nmethod: %s\nexit: %s\nstarted: %s\n\n%s"
                         % (contract, method, code, started, out))
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        return ""
    return path


def settle_write(write, check, caller):
    """Decide what an inconclusive write did, using reads only.

    ``check`` is an idempotent read that returns True once the state this write
    wanted is visible on chain. Nothing here can send a transaction.

    Returns ``(landed, status)``; status is ``landed`` when the chain shows the
    write's effect and ``unsettled`` when it does not (or a read failed) within
    ``WRITE_SETTLE`` seconds. There is no third answer: the text of a write that
    produced no hash is never trusted in either direction.

    A ``reverted`` write is treated as a decision about *this transaction*, not
    about the caller's request. Both contracts reject a write whose id already
    holds the same result, so a revert can coexist with a valid, already-stored
    answer for the exact bytes in question. The read decides: it must match this
    request's bytes or checklist before anything is reported, and a reverted
    write is never given the waiting loop -- either the state is already there or
    the answer is "no".
    """
    reverted = write.get("status") == "reverted"
    try:
        if check():
            return True, "landed"
    except ChainError:
        pass
    if reverted:
        return False, "unsettled"
    # A broadcast transaction shows up within seconds, and one that was never
    # signed never shows up. Waiting is the only honest way to tell them apart.
    deadline = time.time() + WRITE_SETTLE
    while time.time() < deadline:
        time.sleep(WRITE_POLL)
        try:
            if check():
                return True, "landed"
        except ChainError:
            continue
    return False, "unsettled"





class ChainError(RuntimeError):
    pass


# --------------------------------------------------------------- writer bind

SIGNER = {"address": "", "read_at": 0.0}
SIGNER_TTL = 300


def signer_address():
    """The address the local CLI signs with, read from the CLI and cached.

    The auditor contract binds ``submit_audit`` to ``gl.message.sender_address``,
    so the only account TrustGate can honestly audit is its own. Reading the
    address from the CLI (rather than accepting one from the request body) is
    what makes that binding checkable at the edge.
    """
    now = time.time()
    if SIGNER["address"] and now - SIGNER["read_at"] < SIGNER_TTL:
        return SIGNER["address"]
    code, out = _run_cli([GENLAYER, "account", "show"], timeout=90, attempts=2)
    match = re.search(r"0x[0-9a-fA-F]{40}", out)
    if code != 0 or not match:
        raise ChainError("could not read the signing address from the genlayer CLI")
    SIGNER["address"] = match.group(0)
    SIGNER["read_at"] = now
    return match.group(0)


def same_address(left, right):
    return str(left or "").strip().lower() == str(right or "").strip().lower()


def signer_cached():
    """The signing address if it is already known (never triggers a CLI call)."""
    if SIGNER["address"] and time.time() - SIGNER["read_at"] < SIGNER_TTL:
        return SIGNER["address"]
    return ""


def warm_signer():
    """Read the signing address once at startup, so reads never trigger it."""
    try:
        signer_address()
    except Exception:
        pass


# The contract derives the checklist from the caller's criteria text with these
# exact rules; TrustGate re-derives them to recognise its own audit row.
_BULLET = re.compile(r"^(?:[-*+]|\u2022|\d{1,2}[).:]|[a-z][).])\s+", re.IGNORECASE)
MAX_CHECKLIST = 8
MAX_LABEL = 120


def _squeeze(text):
    out = " ".join(str(text).split())
    return out[:MAX_LABEL]


def derive_labels(criteria):
    """The ordered checklist the contract will store for this criteria text."""
    items = []
    for raw in (criteria or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        line = _BULLET.sub("", line).strip()
        if line:
            items.append(_squeeze(line))
    if len(items) < 2 or len(items) > MAX_CHECKLIST:
        return [_squeeze((criteria or "").strip())]
    return items


def verify_audit_record(agent, expected_index, labels):
    """Read the audit row for this job and prove it is this job's row.

    An audit index is only meaningful together with the agent, and the row's
    checklist labels are derived from the criteria this job sent, so a record
    written by a different caller (or a different submission) cannot be passed
    off as this job's result.
    """
    raw = chain_call(AUDITOR, "get_audit", [agent, int(expected_index)])
    if isinstance(raw, str):
        try:
            record = json.loads(raw)
        except Exception:
            return False, None
    elif isinstance(raw, dict):
        record = raw
    else:
        return False, None
    if not isinstance(record, dict) or not record:
        return False, None
    try:
        stored_index = int(record.get("audit_index", -1))
    except Exception:
        return False, None
    if stored_index != int(expected_index):
        return False, None
    if not same_address(record.get("agent"), agent):
        return False, None
    stored_labels = [
        str(row.get("criterion", ""))
        for row in record.get("criteria") or []
        if isinstance(row, dict)
    ]
    if stored_labels != list(labels):
        return False, None
    return True, record


# ------------------------------------------------------------------- storage


@contextlib.contextmanager
def db():
    """Open a connection, commit on success, and always close it.

    `with sqlite3.connect(...)` commits but leaves the handle open, which leaks
    file descriptors under the threaded server and prints ResourceWarnings.
    """
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS keys (
                id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                hash TEXT NOT NULL UNIQUE,
                created_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                calls INTEGER NOT NULL DEFAULT 0
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS usage (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key_id TEXT,
                endpoint TEXT,
                status INTEGER,
                ms INTEGER,
                detail TEXT,
                metered INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            )
        """)
        # Older databases predate the metered column; add it in place.
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(usage)")}
        if "metered" not in cols:
            conn.execute("ALTER TABLE usage ADD COLUMN metered INTEGER NOT NULL DEFAULT 0")
        # Repair rows written before `metered` was tied to a reservation: a
        # metered row without a key cannot belong to any key's quota.
        conn.execute("UPDATE usage SET metered = 0 WHERE metered = 1 AND key_id IS NULL")
        conn.execute("CREATE INDEX IF NOT EXISTS usage_time ON usage(created_at DESC)")


SALT = os.environ.get("TRUSTGATE_SALT", "trustgate-demo-salt")


def hash_key(raw):
    return hashlib.sha256((SALT + raw).encode()).hexdigest()


def create_key(label):
    raw = "tg_" + secrets.token_urlsafe(24)
    key_id = "key_" + secrets.token_hex(6)
    created = int(time.time())
    # BEGIN IMMEDIATE takes a write lock before the COUNT, so two concurrent
    # creators are serialised: the first commits its row before the second
    # reads the count. A plain connect() would start the transaction only at
    # INSERT, letting both see the same "49 active" and both insert.
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN IMMEDIATE")
        active = conn.execute(
            "SELECT COUNT(*) AS n FROM keys WHERE revoked = 0"
        ).fetchone()["n"]
        if active >= MAX_ACTIVE_KEYS:
            conn.rollback()
            raise ValueError("too many active keys; revoke one first")
        conn.execute(
            "INSERT INTO keys (id, label, hash, created_at) VALUES (?, ?, ?, ?)",
            (key_id, label[:60], hash_key(raw), created),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return key_id, raw


def key_calls_today(key_id):
    """Durable count of metered successful calls started today (UTC)."""
    return _quota_seed_count(key_id, int(time.time()) // 86400)


def lookup_key(raw):
    if not raw:
        return None
    with db() as conn:
        row = conn.execute(
            "SELECT id, label, calls, revoked FROM keys WHERE hash = ?", (hash_key(raw),)
        ).fetchone()
    if not row or row["revoked"]:
        return None
    return {"id": row["id"], "label": row["label"], "calls": row["calls"]}


def bump_key(key_id):
    if not key_id:
        return
    with db() as conn:
        conn.execute("UPDATE keys SET calls = calls + 1 WHERE id = ?", (key_id,))


def log_usage(key_id, endpoint, status, ms, detail="", metered=False, created_at=None):
    # `created_at` is the request's start time when the caller has one, so a
    # metered row lands in the same UTC day its quota was reserved against.
    stamp = int(time.time()) if created_at is None else int(created_at)
    with db() as conn:
        conn.execute(
            "INSERT INTO usage (key_id, endpoint, status, ms, detail, metered, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (key_id, endpoint, status, int(ms), detail[:300], 1 if metered else 0, stamp),
        )


def recent_usage(limit=40, key_id=None):
    with db() as conn:
        if key_id:
            rows = conn.execute(
                "SELECT key_id, endpoint, status, ms, detail, created_at"
                " FROM usage WHERE key_id = ? ORDER BY id DESC LIMIT ?",
                (key_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT key_id, endpoint, status, ms, detail, created_at"
                " FROM usage ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
    return [dict(row) for row in rows]


def key_list(key_id=None):
    """One key's own record, or every record when key_id is None.

    Handlers always pass the caller's id: a key must not be able to enumerate
    the other tenants of the same deployment.
    """
    with db() as conn:
        if key_id:
            rows = conn.execute(
                "SELECT id, label, created_at, revoked, calls FROM keys WHERE id = ?",
                (key_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, label, created_at, revoked, calls FROM keys ORDER BY created_at DESC"
            ).fetchall()
    return [dict(row) for row in rows]


# --------------------------------------------------------------------- jobs

JOBS = {}
JOBS_LOCK = threading.Lock()
CACHE = {}
CACHE_TTL = 45
CACHE_LOCK = threading.Lock()

# Every write spawns a thread that shells out to the CLI, and the CLI talks to
# the chain with one unlocked account. Without a ceiling, a burst of POSTs fans
# out into N concurrent consensus rounds and burns the shared account's quota.
MAX_CONCURRENT_JOBS = 3
JOB_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_JOBS)


def cache_get(name):
    with CACHE_LOCK:
        entry = CACHE.get(name)
        if entry and time.time() - entry[0] < CACHE_TTL:
            return entry[1]
        CACHE.pop(name, None)
        return None


def cache_put(name, payload):
    with CACHE_LOCK:
        CACHE[name] = (time.time(), payload)


def cache_drop(*names):
    with CACHE_LOCK:
        for name in names:
            CACHE.pop(name, None)


QUOTA_LOCK = threading.Lock()
QUOTA_USED = {}
# QUOTA_USED is {day: {key_id: count}}.
#
# The whole policy is: a request belongs to the UTC day it STARTED on. Its
# reservation, its settlement and its durable usage row are all stamped with
# that same day, so admission for a given day counts exactly the requests that
# started that day -- no unit is ever added to a bucket that was not checked for
# capacity, and no request is counted in two days.
#
# The clock is read *inside* QUOTA_LOCK: reading it before the lock would let a
# caller decide admission for a day that is already over, or prune a bucket that
# another request is still using.
#
# QUOTA_INFLIGHT[day] counts reservations taken for that day and not yet
# settled. A day bucket is only pruned when its in-flight count is zero, so a
# request that started before midnight keeps its unit counted even after the
# date changes; otherwise a late prune could re-seed the day from the DB as zero
# and admit a second request past the cap.

QUOTA_INFLIGHT = {}


def _today():
    return int(time.time()) // 86400


def _quota_seed_count(key_id, day):
    """Durable count of metered successful calls that started on `day`."""
    midnight = day * 86400
    with db() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM usage WHERE key_id = ? AND created_at >= ?"
            " AND created_at < ? AND metered = 1 AND status < 400",
            (key_id, midnight, midnight + 86400),
        ).fetchone()
    return row["n"]


def _quota_seed(key_id, day):
    """Seed one day's in-memory bucket for a key from durable usage rows."""
    QUOTA_USED.setdefault(day, {})[key_id] = _quota_seed_count(key_id, day)


def _quota_prune(today):
    """Drop buckets of past days that no in-flight request still needs."""
    for day in [d for d in QUOTA_USED if d < today]:
        if QUOTA_INFLIGHT.get(day, 0) == 0:
            QUOTA_USED.pop(day, None)
            QUOTA_INFLIGHT.pop(day, None)


def reserve_call(key_id):
    """Atomically claim one unit of the current day's quota.

    Returns a token ``(key_id, day, started_at)`` or ``None`` when the cap is
    reached. The check-and-increment happens under QUOTA_LOCK against the day's
    bucket, so N parallel callers can never exceed MAX_CALLS_PER_KEY. The token
    pins the request to the day it started on.
    """
    with QUOTA_LOCK:
        # Read the clock inside the lock: the day the admission decision is made
        # for must be the day that is current at decision time.
        now = int(time.time())
        day = now // 86400
        _quota_prune(day)
        bucket = QUOTA_USED.setdefault(day, {})
        if key_id not in bucket:
            _quota_seed(key_id, day)
        if bucket[key_id] >= MAX_CALLS_PER_KEY:
            return None
        bucket[key_id] += 1
        QUOTA_INFLIGHT[day] = QUOTA_INFLIGHT.get(day, 0) + 1
    return (key_id, day, now)


def settle_call(token, success):
    """Settle the unit identified by a reserve_call token.

    On success the unit stays counted in the token's own day bucket (the durable
    usage row is written to that same day, so the two agree). On failure the unit
    is returned to the token's day bucket. Nothing here ever writes to a
    different day's bucket, so a request cannot push a day above its cap.
    """
    if not token:
        return
    key_id, day, _started = token
    with QUOTA_LOCK:
        inflight = QUOTA_INFLIGHT.get(day, 0)
        if inflight <= 1:
            QUOTA_INFLIGHT.pop(day, None)
        else:
            QUOTA_INFLIGHT[day] = inflight - 1
        if success:
            # The unit is already counted; the caller now writes the durable row
            # for the same day, so a later seed of that day agrees with it.
            return
        bucket = QUOTA_USED.get(day)
        if not bucket or key_id not in bucket:
            return
        if bucket[key_id] <= 1:
            bucket.pop(key_id, None)
        else:
            bucket[key_id] -= 1


KEY_ISSUED = {}
KEY_ISSUED_LOCK = threading.Lock()
KEY_ISSUED_PER_IP = 3
KEY_ISSUED_WINDOW = 3600


def key_issue_allowed(ip):
    """Throttle key creation per client IP.

    POST /api/keys is unauthenticated by design (a developer must be able to get
    a first key), so it is the one endpoint a stranger can hammer. A small
    sliding window keeps the key table and the SQLite file bounded.
    """
    now = time.time()
    with KEY_ISSUED_LOCK:
        stamps = [t for t in KEY_ISSUED.get(ip, []) if now - t < KEY_ISSUED_WINDOW]
        if len(stamps) >= KEY_ISSUED_PER_IP:
            KEY_ISSUED[ip] = stamps
            return False, int(KEY_ISSUED_WINDOW - (now - stamps[0]))
        stamps.append(now)
        KEY_ISSUED[ip] = stamps
    return True, 0


def new_job(kind, params, owner=None):
    job_id = uuid.uuid4().hex[:12]
    with JOBS_LOCK:
        if len(JOBS) >= MAX_JOBS:
            # Evict finished jobs only. Dropping a running job would leave the
            # caller polling a 404 while its CLI subprocess is still working.
            finished = [
                (jid, job) for jid, job in JOBS.items() if job["state"] != "running"
            ]
            finished.sort(key=lambda item: item[1]["created"])
            for jid, _job in finished[: max(1, len(finished) // 4)]:
                JOBS.pop(jid, None)
            if len(JOBS) >= MAX_JOBS:
                raise ValueError("job queue is full, retry shortly")
        JOBS[job_id] = {
            "id": job_id,
            "kind": kind,
            "owner": owner,
            "params": params,
            "state": "running",
            "created": time.time(),
            "started": time.time(),
            "finished": None,
            "result": None,
            "error": None,
        }
    return job_id


def job_update(job_id, **fields):
    with JOBS_LOCK:
        if job_id in JOBS:
            JOBS[job_id].update(fields)


def job_get(job_id):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        return dict(job) if job else None


RECONCILE_AFTER = 30


def reconcile_job(job):
    """Try to turn an undetermined job into a verified one with reads only.

    This never re-sends the write. It asks the chain whether the state the job
    wanted is there: for a scan, whether the id is bound to these exact bytes;
    for an audit, whether the row at the next index carries this job's checklist.
    Returns a result dict, or None when the chain still does not show it.
    """
    info = job.get("reconcile") or {}
    kind = info.get("kind")
    try:
        return _reconcile_kind(kind, info)
    except ChainError:
        # A flaky read must not turn a poll into an error: the job stays
        # undetermined and the next poll tries again.
        return None


def _reconcile_kind(kind, info):
    if kind == "scan":
        content_id = info.get("content_id")
        content = info.get("content", "")
        if not content_id or chain_call(SCANNER, "verdict_matches", [content_id, content]) is not True:
            return None
        raw = chain_call(SCANNER, "get_verdict", [content_id])
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except Exception:
                raw = {"raw": raw}
        return {
            "content_id": content_id,
            "status": "done",
            "verified": True,
            "consensus": "ACCEPTED (reconciled)",
            "is_safe": chain_call(SCANNER, "is_safe", [content_id]),
            "scan": raw or {},
            "explorer": f"https://explorer-studio.genlayer.com/address/{SCANNER}",
        }

    if kind == "audit":
        agent = info.get("agent")
        expected = info.get("expected_index")
        labels = info.get("labels") or []
        if not agent or expected is None:
            return None
        landed, record = verify_audit_record(agent, expected, labels)
        if not landed:
            return None
        return {
            "agent": agent,
            "status": "done",
            "verified": True,
            "consensus": "ACCEPTED (reconciled)",
            "audit_index": int(expected),
            "record": record,
            "agent_state": chain_call(AUDITOR, "get_agent", [agent]),
        }

    return None


def run_job(job_id, fn):
    def worker():
        started = time.time()
        try:
            result = fn()
            # A write whose on-chain outcome is unknown is not a success: the
            # job keeps that state so a caller can see the difference instead of
            # reading a record that may not belong to its request.
            state = "done"
            if isinstance(result, dict) and result.get("status") == "undetermined":
                state = "undetermined"
            job_update(job_id, state=state, result=result,
                       finished=time.time(), ms=int((time.time() - started) * 1000))
        except Exception as exc:
            job_update(job_id, state="error", error=str(exc)[:600],
                       finished=time.time(), ms=int((time.time() - started) * 1000))
        finally:
            JOB_SLOTS.release()

    if not JOB_SLOTS.acquire(blocking=False):
        job_update(job_id, state="error",
                   error="too many concurrent chain jobs, retry in a moment",
                   finished=time.time())
        return False
    try:
        threading.Thread(target=worker, daemon=True).start()
    except Exception as exc:
        # If the thread never starts, the worker's finally never runs, so the
        # semaphore slot must be released here and the job marked terminal.
        JOB_SLOTS.release()
        job_update(job_id, state="error",
                   error=f"could not start worker: {exc}"[:200],
                   finished=time.time())
        return False
    return True


# --------------------------------------------------------------- validation


def require_text(value, field, limit):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} is required")
    if len(value) > limit:
        raise ValueError(f"{field} is longer than {limit} characters")
    return value.strip()


def slug(prefix):
    return prefix + "-" + uuid.uuid4().hex[:10]


# ------------------------------------------------------------ domain actions


def do_scan(content, content_id=None, job_id=None):
    """Scan one piece of untrusted text and return the on-chain verdict.

    The scanner binds an id to sha256(content), so this function can prove that
    the verdict it returns is about the bytes the caller sent. It never reports
    a verdict for a write it could not verify.
    """
    content_id = content_id or slug("scan")
    if job_id:
        job_update(
            job_id,
            reconcile={"kind": "scan", "content_id": content_id, "content": content},
        )

    write = chain_write(SCANNER, "scan_text", [content_id, content])
    if write["status"] == "reverted":
        # A revert is not automatically a failure of this call: the id may
        # already hold a verdict for exactly these bytes. The content digest
        # decides, not the CLI message.
        if chain_call(SCANNER, "verdict_matches", [content_id, content]) is not True:
            raise ChainError(write["detail"] or "the scanner rejected the write")

    def digest_matches():
        return chain_call(SCANNER, "verdict_matches", [content_id, content]) is True

    landed, _settled = settle_write(write, digest_matches, "scan_text")
    if not landed:
        # The write may or may not be on chain and no read ties a verdict to
        # these bytes. Report the uncertainty, never a verdict that no read has
        # confirmed, and never send the write again.
        return {
            "content_id": content_id,
            "status": "undetermined",
            "consensus": write["consensus"],
            "tx_hash": write["tx_hash"],
            "log": write.get("log", ""),
            "reason": "the scan write is not verified on chain yet; "
                      "no verdict is returned until a read confirms the digest",
            "explorer": f"https://explorer-studio.genlayer.com/address/{SCANNER}",
        }

    raw = chain_call(SCANNER, "get_verdict", [content_id])
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:
            raw = {"raw": raw}
    record = raw or {}
    verdict = chain_call(SCANNER, "is_safe", [content_id])
    cache_drop("stats")
    return {
        "content_id": content_id,
        "status": "done",
        "verified": True,
        "consensus": write["consensus"],
        "tx_hash": write["tx_hash"],
        "is_safe": verdict,
        "scan": record,
        "explorer": f"https://explorer-studio.genlayer.com/address/{SCANNER}",
    }


def do_audit(agent, task, criteria, output, urls_json="[]", job_id=None):
    """Run one output audit and return the stored record for *this* job.

    Three rules are enforced here, all of them reported by the portal review:
    the audit target must be the account that signs the write, a write whose
    outcome is unknown is never repeated or dressed up as success, and the
    record handed back is read by index and verified against this job's
    checklist before it is returned.
    """
    agent = agent.strip()
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", agent):
        raise ValueError("agent must be a 0x-prefixed 40-byte address")

    signer = signer_address()
    if not same_address(agent, signer):
        raise ValueError(
            "agent must be the account that signs the audit: the contract stores "
            f"submit_audit under the caller address {signer}, so an audit for {agent} "
            "could only be reported by reading someone else's record"
        )

    state = chain_call(AUDITOR, "get_agent", [agent]) or {}
    if not state.get("registered"):
        registered = chain_write(AUDITOR, "register", ["trustgate"])
        if registered["status"] == "reverted":
            raise ChainError(registered["detail"] or "register was rejected")

        def agent_registered():
            return (chain_call(AUDITOR, "get_agent", [agent]) or {}).get("registered") is True

        done, _settled = settle_write(registered, agent_registered, "register")
        state = chain_call(AUDITOR, "get_agent", [agent]) or {}
        if not done or not state.get("registered"):
            return {
                "agent": agent,
                "status": "undetermined",
                "consensus": registered["consensus"],
                "tx_hash": registered["tx_hash"],
                "log": registered.get("log", ""),
                "reason": "agent registration is not confirmed on chain yet; "
                          "the write is not re-sent and no audit is submitted "
                          "until the registration is read back",
            }

    expected_index = int(state.get("audits", 0)) + 1
    labels = derive_labels(criteria)
    if job_id:
        job_update(
            job_id,
            reconcile={
                "kind": "audit",
                "agent": agent,
                "expected_index": expected_index,
                "labels": labels,
            },
        )

    write = chain_write(AUDITOR, "submit_audit", [task, criteria, output, urls_json])
    if write["status"] == "reverted":
        raise ChainError(write["detail"] or "the auditor rejected the audit")

    def row_landed():
        ok, _row = verify_audit_record(agent, expected_index, labels)
        return ok

    landed, _settled = settle_write(write, row_landed, "submit_audit")
    if not landed:
        return {
            "agent": agent,
            "status": "undetermined",
            "consensus": write["consensus"],
            "tx_hash": write["tx_hash"],
            "expected_index": expected_index,
            "log": write.get("log", ""),
            "reason": "no stored audit row matches this job yet; the write is "
                      "not re-sent and no record is reported until a read "
                      "verifies the index and the checklist",
        }

    _ok, record = verify_audit_record(agent, expected_index, labels)

    cache_drop("stats", "agent:" + agent.lower())
    return {
        "agent": agent,
        "status": "done",
        "verified": True,
        "consensus": write["consensus"],
        "tx_hash": write["tx_hash"],
        "audit_index": expected_index,
        "record": record,
        "agent_state": chain_call(AUDITOR, "get_agent", [agent]),
    }


# ------------------------------------------------------------------- server

ROUTES = {}


def route(method, path, auth=True, quota=True):
    def decorate(fn):
        ROUTES[(method, path)] = (fn, auth, quota)
        return fn
    return decorate


class Handler(BaseHTTPRequestHandler):
    server_version = "TrustGate/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

    # -- helpers ---------------------------------------------------------
    def send_json(self, payload, status=200):
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json; charset=utf-8")
        self.send_header("content-length", str(len(body)))
        self.send_header("cache-control", "no-store")
        self.send_header("access-control-allow-origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, path, ctype):
        try:
            with open(path, "rb") as handle:
                body = handle.read()
        except OSError:
            self.send_json({"error": "not found"}, 404)
            return
        self.send_response(200)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("content-length") or 0)
        if length > 1_000_000:
            raise ValueError("body too large")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            raise ValueError("body must be JSON")
        if not isinstance(payload, dict):
            raise ValueError("body must be a JSON object")
        return payload

    def key_from_request(self):
        header = self.headers.get("x-api-key") or ""
        if header:
            return header.strip()
        auth = self.headers.get("authorization") or ""
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return ""

    # -- dispatch --------------------------------------------------------
    def do_GET(self):
        self.dispatch("GET")

    def do_POST(self):
        self.dispatch("POST")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("access-control-allow-origin", "*")
        self.send_header("access-control-allow-headers", "content-type, x-api-key, authorization")
        self.send_header("access-control-allow-methods", "GET, POST, OPTIONS")
        self.send_header("content-length", "0")
        self.end_headers()

    def dispatch(self, method):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if method == "GET" and not path.startswith("/api"):
            return self.serve_static(path)

        entry = ROUTES.get((method, path))
        if not entry and path.startswith("/api/jobs/"):
            # Polling is cheap (no chain call) so it is not quota-metered.
            entry = (Handler.handle_job, True, False)
        if not entry:
            return self.send_json({"error": "no such endpoint", "path": path}, 404)

        fn, auth_required, quota = entry
        started = time.time()
        key = None
        quota_token = None
        if auth_required:
            key = lookup_key(self.key_from_request())
            if not key:
                log_usage(None, path, 401, 0, "bad key")
                return self.send_json(
                    {"error": "missing or invalid API key",
                     "hint": "send x-api-key. POST /api/keys creates one."}, 401)
            if quota:
                quota_token = reserve_call(key["id"])
                if quota_token is None:
                    log_usage(key["id"], path, 429, 0, "daily quota")
                    return self.send_json(
                        {"error": "daily quota reached",
                         "limit": MAX_CALLS_PER_KEY,
                         "reset": "midnight UTC"}, 429)
        try:
            status, payload = fn(self, parsed, method, key)
        except ValueError as exc:
            status, payload = 400, {"error": str(exc)}
        except ChainError as exc:
            status, payload = 502, {"error": "chain call failed", "detail": str(exc)}
        except Exception as exc:
            traceback.print_exc()
            status, payload = 500, {"error": "internal error", "detail": str(exc)[:300]}

        ms = int((time.time() - started) * 1000)
        if key:
            # Settle the exact token returned by reserve_call: it pins the
            # request to the day it started on, so neither a success nor a
            # failure crossing midnight can touch another day's bucket.
            if quota_token is not None:
                settle_call(quota_token, success=(status < 400))
            if status < 400:
                bump_key(key["id"])
        # A metered row is stamped with the request's start time, i.e. the same
        # day the reservation was checked against. Seeding a new day from the DB
        # therefore sees exactly the calls that were admitted for that day.
        # `metered` follows the reservation token, not the route flag: public
        # reads (stats, health) and key creation never reserve a quota unit and
        # must not look metered in the ledger.
        log_usage(key["id"] if key else None, path, status, ms,
                  json.dumps(payload)[:200],
                  metered=(quota_token is not None),
                  created_at=(quota_token[2] if quota_token else None))
        return self.send_json(payload, status)

    def serve_static(self, path):
        rel = "index.html" if path == "/" else path.lstrip("/")
        safe = os.path.normpath(rel)
        if safe.startswith("..") or os.path.isabs(safe):
            return self.send_json({"error": "not found"}, 404)
        full = os.path.join(STATIC, safe)
        if not os.path.isfile(full):
            return self.send_json({"error": "not found"}, 404)
        ext = os.path.splitext(full)[1].lower()
        ctype = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "text/javascript; charset=utf-8",
            ".svg": "image/svg+xml",
            ".png": "image/png",
            ".ico": "image/x-icon",
        }.get(ext, "application/octet-stream")
        return self.send_file(full, ctype)

    # -- endpoints -------------------------------------------------------
    @route("POST", "/api/keys", auth=False, quota=False)
    def handle_create_key(self, parsed, method, key):
        allowed, retry = key_issue_allowed(self.client_address[0])
        if not allowed:
            return 429, {
                "error": "too many keys created from this address",
                "retry_after_seconds": retry,
                "limit": KEY_ISSUED_PER_IP,
                "window": "1 hour",
            }
        body = self.read_json()
        label = require_text(body.get("label", "anonymous"), "label", 60)
        key_id, raw = create_key(label)
        return 201, {
            "id": key_id,
            "label": label,
            "api_key": raw,
            "note": "store this now; it is shown once",
            "auth": {"header": "x-api-key", "bearer": "Authorization: Bearer <key>"},
        }

    @route("GET", "/api/keys", quota=False)
    def handle_list_keys(self, parsed, method, key):
        return 200, {"keys": key_list(key["id"])}

    @route("POST", "/api/keys/revoke", quota=False)
    def handle_revoke(self, parsed, method, key):
        body = self.read_json()
        target = require_text(body.get("id"), "id", 40)
        if target != key["id"]:
            # A key may only revoke itself. Revoking someone else's key would
            # be an authorisation bypass on a multi-tenant deployment.
            return 403, {"error": "a key may only revoke itself", "id": target}
        with db() as conn:
            conn.execute("UPDATE keys SET revoked = 1 WHERE id = ?", (target,))
        return 200, {"revoked": target}

    @route("GET", "/api/health", auth=False, quota=False)
    def handle_health(self, parsed, method, key):
        return 200, {
            "ok": True,
            "service": "trustgate",
            "contracts": {"scanner": SCANNER, "auditor": AUDITOR},
            "signer": signer_cached(),
            "network": "studionet (61999)",
            "uptime": int(time.time() - STARTED),
        }

    @route("POST", "/api/scan", auth=True)
    def handle_scan(self, parsed, method, key):
        body = self.read_json()
        content = require_text(body.get("content"), "content", MAX_CONTENT)
        content_id = body.get("content_id") or slug("scan")
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{3,64}", content_id):
            raise ValueError("content_id must be 3-64 safe characters")
        job_id = new_job("scan", {"content_id": content_id}, owner=key["id"])
        if not run_job(job_id, lambda: do_scan(content, content_id, job_id)):
            return 503, {"job_id": job_id, "error": "busy", "poll": f"/api/jobs/{job_id}"}
        return 202, {"job_id": job_id, "poll": f"/api/jobs/{job_id}"}

    @route("POST", "/api/audit", auth=True)
    def handle_audit(self, parsed, method, key):
        body = self.read_json()
        agent = require_text(body.get("agent"), "agent", 64)
        task = require_text(body.get("task"), "task", MAX_TASK)
        criteria = require_text(body.get("criteria"), "criteria", MAX_CRITERIA)
        output = require_text(body.get("output"), "output", MAX_OUTPUT)
        urls = body.get("evidence_urls") or []
        if not isinstance(urls, list):
            raise ValueError("evidence_urls must be a list")
        # Reject a mismatched target before spending a job slot or a chain call:
        # the auditor contract records submit_audit under the signing address,
        # so an audit aimed at another address could never be this service's
        # record.
        signer = signer_address()
        if not same_address(agent, signer):
            raise ValueError(
                "agent must be the account that signs the audit "
                f"({signer}); the contract binds submit_audit to its caller"
            )
        urls_json = json.dumps([str(u)[:300] for u in urls[:3]])
        job_id = new_job("audit", {"agent": agent}, owner=key["id"])
        if not run_job(job_id, lambda: do_audit(agent, task, criteria, output, urls_json, job_id)):
            return 503, {"job_id": job_id, "error": "busy", "poll": f"/api/jobs/{job_id}"}
        return 202, {"job_id": job_id, "poll": f"/api/jobs/{job_id}"}

    def handle_job(self, parsed, method, key):
        job_id = parsed.path.rstrip("/").rsplit("/", 1)[-1]
        job = job_get(job_id)
        if not job:
            return 404, {"error": "unknown job", "job_id": job_id}
        # A job id is unguessable, but a job is still tenant data: only the key
        # that created it may read its result.
        if job.get("owner") and key and job["owner"] != key["id"]:
            return 404, {"error": "unknown job", "job_id": job_id}

        # An undetermined write is settled by reading the chain, never by
        # resending it. Reading is idempotent, so polling can safely try again.
        if job.get("state") == "undetermined" and method == "POST":
            if time.time() - (job.get("finished") or 0) >= RECONCILE_AFTER:
                reconciled = reconcile_job(job)
                if reconciled:
                    job_update(job_id, state="done", result=reconciled)
                    job = job_get(job_id) or job

        job.pop("params", None)
        job.pop("owner", None)
        job.pop("reconcile", None)
        return 200, job

    @route("GET", "/api/stats", auth=False, quota=False)
    def handle_stats(self, parsed, method, key):
        cached = cache_get("stats")
        if cached is not None:
            return 200, cached
        scanner = chain_call(SCANNER, "get_stats", [])
        auditor = chain_call(AUDITOR, "get_config", [])
        payload = {"scanner": scanner, "auditor_config": auditor, "cached": False}
        cache_put("stats", payload)
        return 200, payload

    @route("GET", "/api/agent", auth=False, quota=False)
    def handle_agent(self, parsed, method, key):
        query = parse_qs(parsed.query)
        address = (query.get("address") or [""])[0]
        if not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
            raise ValueError("address query parameter must be a 0x address")
        cache_key = "agent:" + address.lower()
        cached = cache_get(cache_key)
        if cached is not None:
            return 200, cached
        last = chain_call(AUDITOR, "get_last_audit", [address])
        if isinstance(last, str):
            try:
                last = json.loads(last)
            except Exception:
                last = {"raw": last}
        payload = {
            "agent": chain_call(AUDITOR, "get_agent", [address]),
            "trusted_50": chain_call(AUDITOR, "is_trusted", [address, 50]),
            "last": last,
        }
        cache_put(cache_key, payload)
        return 200, payload

    @route("GET", "/api/usage", quota=False)
    def handle_usage(self, parsed, method, key):
        return 200, {
            "account": key,
            "recent": recent_usage(40, key["id"]),
        }

    @route("GET", "/api/code", quota=False)
    def handle_code(self, parsed, method, key):
        """Return the contract source so the dashboard can show the real code."""
        query = parse_qs(parsed.query)
        which = (query.get("which") or ["scanner"])[0]
        name = "PromptInjectionScanner.py" if which == "scanner" else "AgentOutputAuditor.py"
        for base in (os.path.dirname(HERE), "/home/ehsan/projects/genlayer-build-week"):
            candidate = os.path.join(base, name)
            if os.path.isfile(candidate):
                with open(candidate, encoding="utf-8") as handle:
                    return 200, {"which": which, "name": name, "source": handle.read()}
        return 404, {"error": "source not found on this host"}


STARTED = time.time()


class Server(ThreadingHTTPServer):
    # Default listen backlog is 5; a burst of clients then gets a connection
    # reset instead of a response (seen with 30 parallel scans). The value must
    # be set on the class, because BaseServer.server_activate() calls listen()
    # during __init__, before any assignment on the instance could take effect.
    request_queue_size = 128
    daemon_threads = True
    allow_reuse_address = True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8099)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()

    os.makedirs(STATIC, exist_ok=True)
    init_db()
    threading.Thread(target=warm_signer, daemon=True).start()
    server = Server((args.host, args.port), Handler)
    print(f"trustgate listening on http://{args.host}:{args.port}", flush=True)
    print(f"scanner={SCANNER} auditor={AUDITOR}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("stopping", flush=True)


if __name__ == "__main__":
    main()