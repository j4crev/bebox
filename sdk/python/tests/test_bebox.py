"""Unit and worker-framing tests for the `bebox` Python SDK."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any, Dict, List, Tuple

SDK_ROOT = Path(__file__).resolve().parents[1]
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

import bebox  # noqa: E402


class BeboxSdkTest(unittest.TestCase):
    def setUp(self) -> None:
        bebox._HANDLERS.clear()

    def test_request_and_response_serialization(self) -> None:
        req = bebox.HandlerRequest.from_dict(
            {
                "request_id": "req-123",
                "method": "POST",
                "path": "/orders/7",
                "params": {"id": "7"},
                "query": {"verbose": "1"},
                "headers": {"x-api-key": "k"},
                "body": {"amount": 50},
                "auth": {"sub": "user-1"},
                "context": {"tier": "pro"},
            }
        )
        self.assertEqual(req.request_id, "req-123")
        self.assertEqual(req.method, "POST")
        self.assertEqual(req.params["id"], "7")
        self.assertEqual(req.body, {"amount": 50})

        resp = bebox.json_response(201, {"ok": True}, headers={"x-id": "7"})
        self.assertEqual(
            resp.to_dict(),
            {"status": 201, "headers": {"x-id": "7"}, "json": {"ok": True}},
        )

        text_resp = bebox.text_response(200, "hello")
        self.assertEqual(
            text_resp.to_dict(),
            {"status": 200, "headers": {}, "text": "hello"},
        )

    def test_state_sql_tx_multi_commit_and_journal(self) -> None:
        calls: List[Tuple[str, Dict[str, Any]]] = []
        journal_state: Dict[str, Any] = {}
        commit_attempts = 0

        def caller(op: str, arg: Dict[str, Any]) -> Any:
            nonlocal commit_attempts
            calls.append((op, arg))
            if op == "state.get":
                return {"balance": 500}
            if op == "state.call":
                return {"outcome": "done", "reply": {"balance": 450}}
            if op == "sql.query":
                return {"columns": ["id"], "rows": [{"id": 1}], "rows_affected": 0, "plan": "PrimaryPointLookup"}
            if op == "sql.exec":
                return {"columns": [], "rows": [], "rows_affected": 1, "plan": "Insert"}
            if op == "sql.tx.begin":
                return 77
            if op == "sql.tx.query":
                return {"columns": [], "rows": [], "rows_affected": 1, "plan": "Insert"}
            if op == "sql.tx.commit":
                commit_attempts += 1
                if commit_attempts == 1:
                    raise bebox.BeboxHostError("[SSI_CONFLICT] SSI serialization conflict")
                return {"committed": True, "seq": 3}
            if op == "sql.tx.rollback":
                return True
            if op == "multi_commit":
                return {"committed": True, "raft_index": 5, "state": {"outcome": "done"}, "sql": {"rows_affected": 1}}
            if op == "journal.get":
                key = f"{arg['request_id']}:{arg['step']}"
                if key in journal_state:
                    return {"hit": True, "value": journal_state[key]}
                return {"hit": False}
            if op == "journal.put":
                journal_state[f"{arg['request_id']}:{arg['step']}"] = arg["value"]
                return True
            if op == "now_ms":
                return 1700000000000
            if op == "rand_u64":
                return 999
            if op == "version":
                return "0.3.0"
            if op == "fetch":
                return {"status": 200, "headers": {}, "body": {"charged": True}}
            if op == "call":
                return {"score": 0.9}
            if op == "log":
                return None
            raise AssertionError(f"unexpected op {op}")

        ctx = bebox.BeboxContext("req-1", caller)
        self.assertEqual(ctx.state.get("accounts", 1), {"balance": 500})
        self.assertEqual(ctx.state.call("Debit", "req-1", {"amount": 50})["outcome"], "done")
        self.assertEqual(ctx.sql.query("SELECT id FROM orders WHERE id = $1", [1])["rows"][0]["id"], 1)
        self.assertEqual(ctx.sql.exec("INSERT INTO orders (id) VALUES ($1)", [2])["rows_affected"], 1)

        # Callback tx retries once on SSI conflict and succeeds on the second attempt.
        tx_runs = 0

        def run_tx(tx: bebox.SqlTx) -> str:
            nonlocal tx_runs
            tx_runs += 1
            tx.exec("INSERT INTO orders (id) VALUES ($1)", [tx_runs])
            return "committed"

        self.assertEqual(ctx.sql.tx(run_tx), "committed")
        self.assertEqual(tx_runs, 2)

        # Context-manager tx rolls back on exception.
        with self.assertRaisesRegex(ValueError, "boom"):
            with ctx.sql.tx() as tx:
                tx.exec("INSERT INTO orders (id) VALUES ($1)", [99])
                raise ValueError("boom")
        self.assertIn("sql.tx.rollback", [op for op, _ in calls])

        # MultiCommit, fetch, call, clock, rand, log, and journal replay.
        mc = ctx.multi_commit("Debit", "req-1", {"amount": 10}, "INSERT INTO orders (id) VALUES ($1)", [3])
        self.assertTrue(mc["committed"])
        self.assertEqual(ctx.fetch("billing", "POST", "/charge", body={"a": 1})["status"], 200)
        self.assertEqual(ctx.call("risk", {"a": 1}), {"score": 0.9})
        self.assertEqual(ctx.now_ms(), 1700000000000)
        self.assertEqual(ctx.rand_u64(), 999)
        self.assertEqual(ctx.version, "0.3.0")
        ctx.log("info", "ok")

        step_calls = 0

        def compute() -> Dict[str, int]:
            nonlocal step_calls
            step_calls += 1
            return {"n": 42}

        self.assertEqual(ctx.journal("step-a", compute), {"n": 42})
        self.assertEqual(ctx.journal("step-a", compute), {"n": 42})
        self.assertEqual(step_calls, 1)

    def test_dispatch_and_unknown_handler(self) -> None:
        @bebox.handler("echo")
        def echo(req: bebox.HandlerRequest, ctx: bebox.BeboxContext) -> Dict[str, Any]:
            return {"id": ctx.request_id, "path": req.path}

        ok = bebox.dispatch("echo", {"request_id": "r1", "method": "GET", "path": "/hi"}, lambda op, arg: None)
        self.assertEqual(ok["status"], 200)
        self.assertEqual(ok["json"], {"id": "r1", "path": "/hi"})

        missing = bebox.dispatch("nope", {"request_id": "r2", "method": "GET", "path": "/"}, lambda op, arg: None)
        self.assertEqual(missing["status"], 500)

    def test_serve_worker_isolates_stdout_and_handles_host_calls(self) -> None:
        worker_code = """
import bebox

@bebox.handler("ping")
def ping(req, ctx):
    print("debug log that must go to stderr, not IPC stdout")
    now = ctx.now_ms()
    return bebox.json_response(200, {"pong": True, "now": now})

bebox.serve_worker()
"""
        env = dict(os.environ)
        env["PYTHONPATH"] = str(SDK_ROOT)
        with subprocess.Popen(
            [sys.executable, "-c", worker_code],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        ) as proc:
            assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
            proc.stdin.write(
                json.dumps(
                    {
                        "type": "invoke",
                        "export": "ping",
                        "request": {"request_id": "r-worker", "method": "GET", "path": "/ping"},
                    }
                )
                + "\n"
            )
            proc.stdin.flush()

            host_call = json.loads(proc.stdout.readline())
            self.assertEqual(host_call["type"], "host_call")
            self.assertEqual(host_call["op"], "now_ms")

            proc.stdin.write(json.dumps({"ok": True, "value": 123456}) + "\n")
            proc.stdin.flush()

            response_msg = json.loads(proc.stdout.readline())
            self.assertEqual(response_msg["type"], "response")
            self.assertEqual(response_msg["response"]["status"], 200)
            self.assertEqual(response_msg["response"]["json"], {"pong": True, "now": 123456})

            proc.stdin.close()
            stderr_out = proc.stderr.read()
            proc.wait(timeout=5)
        self.assertIn("debug log that must go to stderr", stderr_out)

    def test_streaming_and_multi_headers(self) -> None:
        import base64

        ops: List[Tuple[str, Dict[str, Any]]] = []
        chunks = [base64.b64encode(b"hel").decode("ascii"), base64.b64encode(b"lo").decode("ascii")]

        def caller(op: str, arg: Dict[str, Any]) -> Any:
            ops.append((op, arg))
            if op == "fetch.stream.open":
                return {"stream_id": 7, "status": 200, "headers": {"content-type": "text/plain"}}
            if op == "fetch.stream.read":
                if chunks:
                    return {"done": False, "chunk_base64": chunks.pop(0)}
                return {"done": True}
            if op == "fetch.stream.close":
                return True
            if op in ("stream.start", "stream.write", "stream.close"):
                return True
            raise AssertionError(f"unexpected op {op}")

        ctx = bebox.BeboxContext("req-stream", caller)
        with ctx.fetch_stream_open("upstream", "GET", "/stream") as stream:
            self.assertEqual(stream.status, 200)
            self.assertEqual(stream.read(16), b"hel")
            self.assertEqual(stream.read(16), b"lo")
            self.assertIsNone(stream.read(16))

        ctx.stream_start(200, {"content-type": "text/plain"})
        ctx.stream_write("hi ")
        ctx.stream_write(b"there")
        ctx.stream_close()

        resp = (
            bebox.text_response(200, "ok")
            .append_header("set-cookie", "a=1")
            .append_header("set-cookie", "b=2")
        )
        self.assertEqual(
            resp.to_dict()["multi_headers"],
            [["set-cookie", "a=1"], ["set-cookie", "b=2"]],
        )
        self.assertEqual(
            [o[0] for o in ops],
            [
                "fetch.stream.open",
                "fetch.stream.read",
                "fetch.stream.read",
                "fetch.stream.read",
                "stream.start",
                "stream.write",
                "stream.write",
                "stream.close",
            ],
        )


if __name__ == "__main__":
    unittest.main()
