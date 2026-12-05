"""First-class Python SDK for `bebox` backends.

Supports both:
- Tier 3 supervised native Python workers (`bebox.serve_worker()`) for PyTorch,
  NumPy, pandas, and standard Python libraries with full bidirectional `ctx.db`,
  `ctx.fetch`, `ctx.journal`, and `ctx.call` access over stdio NDJSON RPC.
- Tier 1A Wasm handlers (`componentize-py` / custom host_call adapter).
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional, TypeVar

T = TypeVar("T")


@dataclass
class HandlerRequest:
    request_id: str
    method: str
    path: str
    params: Dict[str, Any] = field(default_factory=dict)
    query: Dict[str, Any] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    body: Any = None
    auth: Any = None
    context: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "HandlerRequest":
        return cls(
            request_id=str(d.get("request_id", "")),
            method=str(d.get("method", "GET")),
            path=str(d.get("path", "/")),
            params=dict(d.get("params") or {}),
            query=dict(d.get("query") or {}),
            headers=dict(d.get("headers") or {}),
            body=d.get("body"),
            auth=d.get("auth"),
            context=dict(d.get("context") or {}),
        )


@dataclass
class HandlerResponse:
    status: int = 200
    headers: Dict[str, str] = field(default_factory=dict)
    json: Any = None
    text: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"status": int(self.status), "headers": self.headers}
        if self.json is not None:
            out["json"] = self.json
        if self.text is not None:
            out["text"] = self.text
        return out


def json_response(status: int, payload: Any, headers: Optional[Dict[str, str]] = None) -> HandlerResponse:
    return HandlerResponse(status=status, headers=headers or {}, json=payload)


def text_response(status: int, body: str, headers: Optional[Dict[str, str]] = None) -> HandlerResponse:
    return HandlerResponse(status=status, headers=headers or {}, text=body)


class BeboxHostError(RuntimeError):
    """Raised when a `bebox` host capability call returns an error."""


class StateClient:
    """Typed client for embedded / Raft-replicated `[state]` (`dimedb`)."""

    def __init__(self, caller: Callable[[str, Dict[str, Any]], Any]) -> None:
        self._caller = caller

    def get(self, table: str, key: Any) -> Optional[Dict[str, Any]]:
        return self._caller("state.get", {"table": table, "key": key})

    def list(self, table: str, after: Any = None, limit: int = 100) -> Dict[str, Any]:
        return self._caller("state.list", {"table": table, "after": after, "limit": limit})

    def find(self, table: str, index: str, value: Any, limit: int = 100) -> Dict[str, Any]:
        return self._caller("state.find", {"table": table, "index": index, "value": value, "limit": limit})

    def call(self, command: str, request_id: Any, args: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self._caller("state.call", {"command": command, "request_id": request_id, "args": args or {}})

    def lookup(self, request_id: Any) -> Dict[str, Any]:
        return self._caller("state.lookup", {"request_id": request_id})


class SqlTx:
    """Open interactive `rodedb` SSI transaction (supports context-manager `with ctx.sql.tx() as tx:`)."""

    def __init__(self, tx_id: int, caller: Callable[[str, Dict[str, Any]], Any]) -> None:
        self._tx_id = int(tx_id)
        self._caller = caller
        self._closed = False

    def query(self, sql: str, params: Optional[list[Any]] = None) -> Dict[str, Any]:
        return self._caller(
            "sql.tx.query",
            {"tx_id": self._tx_id, "sql": str(sql), "params": list(params or [])},
        )

    def exec(self, sql: str, params: Optional[list[Any]] = None) -> Dict[str, Any]:
        return self.query(sql, params)

    def commit(self) -> Dict[str, Any]:
        self._closed = True
        return self._caller("sql.tx.commit", {"tx_id": self._tx_id})

    def rollback(self) -> None:
        if not self._closed:
            self._closed = True
            self._caller("sql.tx.rollback", {"tx_id": self._tx_id})

    def __enter__(self) -> "SqlTx":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        if exc_type is not None:
            try:
                self.rollback()
            except Exception:  # noqa: BLE001
                pass
            return False
        if not self._closed:
            self.commit()
        return False


class SqlClient:
    """Client for embedded / Raft-replicated `[sql]` (`rodedb`) relational, JSONB, BM25, and vector SQL."""

    def __init__(self, caller: Callable[[str, Dict[str, Any]], Any]) -> None:
        self._caller = caller

    def query(self, sql: str, params: Optional[list[Any]] = None) -> Dict[str, Any]:
        return self._caller("sql.query", {"sql": str(sql), "params": list(params or [])})

    def exec(self, sql: str, params: Optional[list[Any]] = None) -> Dict[str, Any]:
        return self._caller("sql.exec", {"sql": str(sql), "params": list(params or [])})

    def tx(self, fn: Optional[Callable[[SqlTx], T]] = None) -> Any:
        """Runs an interactive SSI transaction.

        - Callback style (`ctx.sql.tx(lambda tx: ...)`): automatically retries up to 8 times
          on SSI OCC conflicts.
        - Context-manager style (`with ctx.sql.tx() as tx:`): commits on clean exit and rolls
          back automatically on exception.
        """
        if fn is None:
            tx_id = int(self._caller("sql.tx.begin", {}))
            return SqlTx(tx_id, self._caller)
        for attempt in range(8):
            tx_id = int(self._caller("sql.tx.begin", {}))
            handle = SqlTx(tx_id, self._caller)
            try:
                with handle:
                    return fn(handle)
            except BeboxHostError as exc:
                if "conflict" in str(exc).lower() and attempt < 7:
                    continue
                raise
        return None


class BeboxContext:
    """Capability context exposed to every Python `bebox` handler."""

    def __init__(self, request_id: str, caller: Callable[[str, Dict[str, Any]], Any]) -> None:
        self.request_id = request_id
        self._caller = caller
        self.state = StateClient(caller)
        self.sql = SqlClient(caller)

    def multi_commit(
        self,
        state_command: str,
        request_id: Any,
        state_args: Optional[Dict[str, Any]],
        sql: str,
        sql_params: Optional[list[Any]] = None,
    ) -> Dict[str, Any]:
        """Single-Cluster Mode atomic commit across BOTH `[state]` and `[sql]` in one Raft entry."""
        return self._caller(
            "multi_commit",
            {
                "state_command": str(state_command),
                "request_id": request_id,
                "state_args": state_args or {},
                "sql": str(sql),
                "sql_params": list(sql_params or []),
            },
        )

    def fetch(
        self,
        service: str,
        method: str,
        path: str,
        headers: Optional[Dict[str, str]] = None,
        body: Any = None,
    ) -> Dict[str, Any]:
        return self._caller(
            "fetch",
            {
                "service": service,
                "method": method,
                "path": path,
                "headers": headers or {},
                "body": body,
            },
        )

    def call(self, name: str, args: Optional[Dict[str, Any]] = None) -> Any:
        return self._caller("call", {"name": name, "args": args or {}})

    def now_ms(self) -> int:
        return int(self._caller("now_ms", {}))

    def rand_u64(self) -> int:
        return int(self._caller("rand_u64", {}))

    @property
    def version(self) -> str:
        """Semantic version of the running `bebox` runtime binary (e.g. `"0.3.0"`)."""
        return str(self._caller("version", {}))

    def journal(self, step: str, fn: Callable[[], T]) -> T:
        existing = self._caller("journal.get", {"request_id": self.request_id, "step": step})
        if isinstance(existing, dict) and existing.get("hit"):
            return existing.get("value")
        val = fn()
        self._caller("journal.put", {"request_id": self.request_id, "step": step, "value": val})
        return val

    def log(self, level: str, message: str) -> None:
        self._caller("log", {"level": level, "message": message})


HandlerFn = Callable[[HandlerRequest, BeboxContext], Any]
_HANDLERS: Dict[str, HandlerFn] = {}


def handler(name: Optional[str] = None) -> Callable[[HandlerFn], HandlerFn]:
    """Decorator registering a Python function as a `bebox` route/function handler."""

    def decorator(fn: HandlerFn) -> HandlerFn:
        export = name or fn.__name__
        _HANDLERS[export] = fn
        return fn

    return decorator


def dispatch(
    export: str,
    raw_request: Dict[str, Any],
    caller: Callable[[str, Dict[str, Any]], Any],
) -> Dict[str, Any]:
    fn = _HANDLERS.get(export)
    if fn is None:
        return json_response(500, {"error": f"unknown Python handler `{export}`"}).to_dict()
    req = HandlerRequest.from_dict(raw_request)
    ctx = BeboxContext(req.request_id, caller)
    res = fn(req, ctx)
    if isinstance(res, HandlerResponse):
        return res.to_dict()
    if isinstance(res, dict) and ("status" in res or "json" in res or "text" in res):
        return res
    return json_response(200, res).to_dict()


def serve_worker() -> None:
    """Runs the Tier 3 supervised stdio NDJSON RPC event loop."""
    import os

    stdin = sys.stdin
    # Duplicate fd 1 for dedicated NDJSON RPC framing and redirect application
    # stdout (fd 1 & sys.stdout) to stderr so `print()` or native C library writes
    # can never inject forged `host_call` frames onto the IPC pipe.
    ipc_fd = os.dup(1)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    stdout = os.fdopen(ipc_fd, "w", encoding="utf-8", buffering=1)

    def stdio_caller(op: str, arg: Dict[str, Any]) -> Any:
        stdout.write(json.dumps({"type": "host_call", "op": op, "arg": arg}) + "\n")
        stdout.flush()
        reply_line = stdin.readline()
        if not reply_line:
            raise BeboxHostError("EOF waiting for bebox host_result")
        reply = json.loads(reply_line)
        if not reply.get("ok"):
            raise BeboxHostError(str(reply.get("error", "unknown host error")))
        return reply.get("value")

    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            if msg.get("type") != "invoke":
                stdout.write(json.dumps({"type": "error", "error": "expected invoke message"}) + "\n")
                stdout.flush()
                continue
            resp = dispatch(str(msg.get("export", "handler")), msg.get("request") or {}, stdio_caller)
            stdout.write(json.dumps({"type": "response", "response": resp}) + "\n")
            stdout.flush()
        except Exception as exc:  # noqa: BLE001
            stdout.write(json.dumps({"type": "error", "error": str(exc)}) + "\n")
            stdout.flush()


__all__ = [
    "BeboxContext",
    "BeboxHostError",
    "HandlerRequest",
    "HandlerResponse",
    "SqlClient",
    "SqlTx",
    "StateClient",
    "dispatch",
    "handler",
    "json_response",
    "serve_worker",
    "text_response",
]
