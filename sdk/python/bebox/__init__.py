"""First-class Python SDK for `bebox` backends.

Supports both:
- Tier 3 supervised native Python workers (`bebox.serve_worker()`) for PyTorch,
  NumPy, pandas, and standard Python libraries with full bidirectional `ctx.db`,
  `ctx.fetch`, `ctx.journal`, and `ctx.call` access over stdio NDJSON RPC.
- Tier 1A Wasm handlers (`componentize-py` / custom host_call adapter).
"""

from __future__ import annotations

import base64
import json
import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional, TypeVar, Union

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
    raw_body_base64: Optional[str] = None
    auth: Any = None
    context: Dict[str, Any] = field(default_factory=dict)

    def raw_body_bytes(self) -> bytes:
        if not self.raw_body_base64:
            return b""
        return base64.b64decode(self.raw_body_base64)

    def raw_body_text(self) -> str:
        return self.raw_body_bytes().decode("utf-8")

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
            raw_body_base64=d.get("raw_body_base64"),
            auth=d.get("auth"),
            context=dict(d.get("context") or {}),
        )


@dataclass
class HandlerResponse:
    status: int = 200
    headers: Dict[str, str] = field(default_factory=dict)
    multi_headers: list[list[str]] = field(default_factory=list)
    json: Any = None
    text: Optional[str] = None
    body_base64: Optional[str] = None

    def append_header(self, name: str, value: str) -> "HandlerResponse":
        self.multi_headers.append([str(name), str(value)])
        return self

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"status": int(self.status), "headers": self.headers}
        if self.multi_headers:
            out["multi_headers"] = [[str(k), str(v)] for k, v in self.multi_headers]
        if self.json is not None:
            out["json"] = self.json
        if self.text is not None:
            out["text"] = self.text
        if self.body_base64 is not None:
            out["body_base64"] = self.body_base64
        return out


class OutboundStream:
    """Handle for reading and closing a streaming outbound HTTP response."""

    def __init__(
        self,
        stream_id: int,
        status: int,
        headers: Dict[str, str],
        caller: Callable[[str, Dict[str, Any]], Any],
    ) -> None:
        self.stream_id = int(stream_id)
        self.status = int(status)
        self.headers = dict(headers)
        self._caller = caller
        self._closed = False

    def read(self, max_bytes: int = 65536) -> Optional[bytes]:
        if self._closed:
            return None
        res = self._caller(
            "fetch.stream.read",
            {"stream_id": self.stream_id, "max_bytes": int(max_bytes)},
        )
        if isinstance(res, dict) and res.get("done"):
            self._closed = True
            return None
        b64 = res.get("chunk_base64") if isinstance(res, dict) else None
        if not isinstance(b64, str):
            raise BeboxHostError("fetch.stream.read response missing `chunk_base64`")
        return base64.b64decode(b64)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._caller("fetch.stream.close", {"stream_id": self.stream_id})

    def __enter__(self) -> "OutboundStream":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self.close()
        return False


def json_response(status: int, payload: Any, headers: Optional[Dict[str, str]] = None) -> HandlerResponse:
    return HandlerResponse(status=status, headers=headers or {}, json=payload)


def text_response(status: int, body: str, headers: Optional[Dict[str, str]] = None) -> HandlerResponse:
    return HandlerResponse(status=status, headers=headers or {}, text=body)


def bytes_response(status: int, data: bytes, headers: Optional[Dict[str, str]] = None) -> HandlerResponse:
    return HandlerResponse(
        status=status,
        headers=headers or {},
        body_base64=base64.b64encode(data).decode("ascii"),
    )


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

    def enqueue(
        self,
        queue: str,
        payload: Any = None,
        delay_ms: int = 0,
        dedupe_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self._caller(
            "sql.tx.enqueue",
            {
                "tx_id": self._tx_id,
                "queue": str(queue),
                "payload": payload,
                "delay_ms": int(delay_ms),
                "dedupe_key": dedupe_key,
            },
        )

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
                if "[ssi_conflict]" in str(exc).lower() and attempt < 7:
                    continue
                raise
        return None


class BlobsClient:
    """Client for declared `[blobs.<name>]` object storage buckets."""

    def __init__(self, caller: Callable[[str, Dict[str, Any]], Any]) -> None:
        self._caller = caller

    def put(
        self,
        bucket: str,
        key: str,
        data: Union[bytes, bytearray, str],
        content_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        return self._caller(
            "blobs.put",
            {
                "bucket": str(bucket),
                "key": str(key),
                "data_base64": base64.b64encode(raw).decode("ascii"),
                "content_type": content_type,
            },
        )

    def get(self, bucket: str, key: str) -> Optional[bytes]:
        res = self._caller("blobs.get", {"bucket": str(bucket), "key": str(key)})
        if res is None:
            return None
        return base64.b64decode(res["body_base64"])

    def head(self, bucket: str, key: str) -> Dict[str, Any]:
        return self._caller("blobs.head", {"bucket": str(bucket), "key": str(key)})

    def delete(self, bucket: str, key: str) -> bool:
        return bool(self._caller("blobs.delete", {"bucket": str(bucket), "key": str(key)}))

    def list(self, bucket: str, prefix: str = "") -> list[str]:
        return list(self._caller("blobs.list", {"bucket": str(bucket), "prefix": str(prefix)}))

    def presign(self, bucket: str, method: str, key: str, expires_in_secs: int = 300) -> Dict[str, Any]:
        return self._caller(
            "blobs.presign",
            {
                "bucket": str(bucket),
                "method": str(method),
                "key": str(key),
                "expires_in_secs": int(expires_in_secs),
            },
        )

    def presign_get(self, bucket: str, key: str, expires_in_secs: int = 300) -> Dict[str, Any]:
        return self.presign(bucket, "GET", key, expires_in_secs)

    def presign_put(self, bucket: str, key: str, expires_in_secs: int = 300) -> Dict[str, Any]:
        return self.presign(bucket, "PUT", key, expires_in_secs)


class WsClient:
    """Client for native `[[ws]]` WebSocket room pub/sub and messaging."""

    def __init__(self, caller: Callable[[str, Dict[str, Any]], Any]) -> None:
        self._caller = caller

    def send(self, data: Any) -> bool:
        if isinstance(data, (bytes, bytearray)):
            return bool(self._caller("ws.send", {"conn_id": None, "data": base64.b64encode(bytes(data)).decode("ascii"), "is_binary": True}))
        return bool(self._caller("ws.send", {"conn_id": None, "data": data, "is_binary": False}))

    def send_to(self, conn_id: str, data: Any) -> bool:
        if isinstance(data, (bytes, bytearray)):
            return bool(self._caller("ws.send", {"conn_id": str(conn_id), "data": base64.b64encode(bytes(data)).decode("ascii"), "is_binary": True}))
        return bool(self._caller("ws.send", {"conn_id": str(conn_id), "data": data, "is_binary": False}))

    def broadcast(self, room: str, data: Any, exclude_self: bool = False) -> int:
        if isinstance(data, (bytes, bytearray)):
            return int(self._caller("ws.broadcast", {"room": str(room), "data": base64.b64encode(bytes(data)).decode("ascii"), "is_binary": True, "exclude_self": bool(exclude_self)}))
        return int(self._caller("ws.broadcast", {"room": str(room), "data": data, "is_binary": False, "exclude_self": bool(exclude_self)}))

    def join(self, room: str) -> bool:
        return bool(self._caller("ws.join", {"room": str(room)}))

    def leave(self, room: str) -> bool:
        return bool(self._caller("ws.leave", {"room": str(room)}))

    def close(self, code: int = 1000, reason: str = "") -> bool:
        return bool(self._caller("ws.close", {"code": int(code), "reason": str(reason)}))


class JobsClient:
    """Client for durable `[[job]]` background queues."""

    def __init__(self, caller: Callable[[str, Dict[str, Any]], Any]) -> None:
        self._caller = caller

    def enqueue(
        self,
        queue: str,
        payload: Any = None,
        delay_ms: int = 0,
        dedupe_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self._caller(
            "jobs.enqueue",
            {
                "queue": str(queue),
                "payload": payload,
                "delay_ms": int(delay_ms),
                "dedupe_key": dedupe_key,
            },
        )

    def get(self, job_id: str) -> Optional[Dict[str, Any]]:
        return self._caller("jobs.get", {"id": str(job_id)})

    def cancel(self, job_id: str) -> bool:
        return bool(self._caller("jobs.cancel", {"id": str(job_id)}))


class WorkflowsClient:
    """Client for durable `[[workflow]]` runs."""

    def __init__(self, caller: Callable[[str, Dict[str, Any]], Any]) -> None:
        self._caller = caller

    def start(self, name: str, input_val: Any = None, run_id: Optional[str] = None) -> Dict[str, Any]:
        return self._caller("workflows.start", {"name": str(name), "input": input_val, "id": run_id})

    def get(self, workflow_id: str) -> Optional[Dict[str, Any]]:
        return self._caller("workflows.get", {"id": str(workflow_id)})

    def signal(self, workflow_id: str, event: str, payload: Any = None) -> Dict[str, Any]:
        return self._caller(
            "workflows.signal",
            {"id": str(workflow_id), "event": str(event), "payload": payload},
        )

    def cancel(self, workflow_id: str) -> bool:
        return bool(self._caller("workflows.cancel", {"id": str(workflow_id)}))


class WorkflowRunContext:
    """In-workflow suspension helpers (`sleep`, `wait_event`) inside a `[[workflow]]` handler."""

    def __init__(self, caller: Callable[[str, Dict[str, Any]], Any]) -> None:
        self._caller = caller

    def sleep(self, step: str, duration_ms: int) -> Dict[str, Any]:
        return self._caller("workflow.sleep", {"step": str(step), "duration_ms": int(duration_ms)})

    def wait_event(self, event: str, timeout_ms: Optional[int] = None) -> Dict[str, Any]:
        return self._caller(
            "workflow.wait_event",
            {"event": str(event), "timeout_ms": int(timeout_ms) if timeout_ms is not None else None},
        )


class BeboxContext:
    """Capability context exposed to every Python `bebox` handler."""

    def __init__(self, request_id: str, caller: Callable[[str, Dict[str, Any]], Any]) -> None:
        self.request_id = request_id
        self._caller = caller
        self.state = StateClient(caller)
        self.sql = SqlClient(caller)
        self.blobs = BlobsClient(caller)
        self.ws = WsClient(caller)
        self.jobs = JobsClient(caller)
        self.workflows = WorkflowsClient(caller)
        self.workflow = WorkflowRunContext(caller)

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
        body_text: Optional[str] = None,
        body_base64: Optional[str] = None,
    ) -> Dict[str, Any]:
        req: Dict[str, Any] = {
            "service": service,
            "method": method,
            "path": path,
            "headers": headers or {},
            "body": body,
        }
        if body_text is not None:
            req["body_text"] = body_text
        if body_base64 is not None:
            req["body_base64"] = body_base64
        return self._caller("fetch", req)

    def fetch_all(self, requests: list[Dict[str, Any]]) -> list[Dict[str, Any]]:
        """Executes multiple declared `[outbound.<service>]` requests concurrently."""
        return list(self._caller("fetch_all", {"requests": requests}))

    def fetch_stream_open(
        self,
        service: str,
        method: str,
        path: str,
        headers: Optional[Dict[str, str]] = None,
        body: Any = None,
        body_text: Optional[str] = None,
        body_base64: Optional[str] = None,
    ) -> OutboundStream:
        """Opens a streaming outbound response from a declared `[outbound.<service>]` endpoint."""
        req: Dict[str, Any] = {
            "service": service,
            "method": method,
            "path": path,
            "headers": headers or {},
            "body": body,
        }
        if body_text is not None:
            req["body_text"] = body_text
        if body_base64 is not None:
            req["body_base64"] = body_base64
        meta = self._caller("fetch.stream.open", req)
        return OutboundStream(
            stream_id=int(meta["stream_id"]),
            status=int(meta.get("status", 200)),
            headers=dict(meta.get("headers") or {}),
            caller=self._caller,
        )

    def stream_start(self, status: int = 200, headers: Optional[Dict[str, str]] = None) -> bool:
        """Begins streaming an HTTP response body to the client."""
        return bool(
            self._caller(
                "stream.start",
                {"status": int(status), "headers": dict(headers or {})},
            )
        )

    def stream_write(self, chunk: Union[str, bytes, bytearray]) -> bool:
        """Writes a UTF-8 text or raw binary chunk to the active response stream."""
        if isinstance(chunk, (bytes, bytearray)):
            arg = {"chunk_base64": base64.b64encode(bytes(chunk)).decode("ascii")}
        else:
            arg = {"chunk": str(chunk)}
        return bool(self._caller("stream.write", arg))

    def stream_close(self) -> bool:
        """Closes the active response stream."""
        return bool(self._caller("stream.close", {}))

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
    if isinstance(res, dict) and (
        "status" in res or "json" in res or "text" in res or "body_base64" in res
    ):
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
    "BlobsClient",
    "HandlerRequest",
    "HandlerResponse",
    "JobsClient",
    "OutboundStream",
    "SqlClient",
    "SqlTx",
    "StateClient",
    "WorkflowRunContext",
    "WorkflowsClient",
    "WsClient",
    "bytes_response",
    "dispatch",
    "handler",
    "json_response",
    "serve_worker",
    "text_response",
]
