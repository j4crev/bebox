// Package bebox provides the first-class Go SDK for `bebox` backends.
//
// Write handlers once and run them either:
//   - Tier 1A (in-process Wasmtime): `GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o handler.wasm .`
//   - Tier 3 (supervised native Go worker): `go build -o worker .` calling `bebox.ServeWorker()`
package bebox

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// Request is the portable HTTP/RPC request envelope passed into handlers.
type Request struct {
	RequestID     string            `json:"request_id"`
	Method        string            `json:"method"`
	Path          string            `json:"path"`
	Params        map[string]any    `json:"params,omitempty"`
	Query         map[string]any    `json:"query,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	Body          json.RawMessage   `json:"body,omitempty"`
	RawBodyBase64 string            `json:"raw_body_base64,omitempty"`
	Auth          any               `json:"auth,omitempty"`
	Context       map[string]any    `json:"context,omitempty"`
}

// RawBodyBytes decodes the exact unmodified raw request bytes (for webhook HMAC verification and binary uploads).
func (r *Request) RawBodyBytes() ([]byte, error) {
	if r.RawBodyBase64 == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(r.RawBodyBase64)
}

// RawBodyText decodes the exact unmodified raw request body as UTF-8 text.
func (r *Request) RawBodyText() (string, error) {
	b, err := r.RawBodyBytes()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// DecodeBody unmarshals the JSON request body into dst.
func (r *Request) DecodeBody(dst any) error {
	if len(r.Body) == 0 {
		return nil
	}
	return json.Unmarshal(r.Body, dst)
}

// Response is the portable response returned by handlers.
type Response struct {
	Status       int               `json:"status"`
	Headers      map[string]string `json:"headers,omitempty"`
	MultiHeaders [][2]string       `json:"multi_headers,omitempty"`
	JSON         any               `json:"json,omitempty"`
	Text         *string           `json:"text,omitempty"`
	BodyBase64   string            `json:"body_base64,omitempty"`
}

// AppendHeader appends a multi-value header (e.g. Set-Cookie, Link) without overwriting earlier values.
func (r Response) AppendHeader(name, value string) Response {
	r.MultiHeaders = append(r.MultiHeaders, [2]string{name, value})
	return r
}

// JSON builds a JSON Response with the given HTTP status code.
func JSON(status int, payload any) Response {
	return Response{Status: status, JSON: payload}
}

// Text builds a plain-text Response with the given HTTP status code.
func Text(status int, body string) Response {
	return Response{Status: status, Text: &body}
}

// Bytes builds a binary Response with the given HTTP status code.
func Bytes(status int, data []byte) Response {
	return Response{Status: status, BodyBase64: base64.StdEncoding.EncodeToString(data)}
}

// BytesWithContentType builds a binary Response with an explicit Content-Type header.
func BytesWithContentType(status int, contentType string, data []byte) Response {
	return Response{
		Status:     status,
		Headers:    map[string]string{"content-type": contentType},
		BodyBase64: base64.StdEncoding.EncodeToString(data),
	}
}

// OutboundRequest describes a declared `[outbound.<service>]` HTTP request.
type OutboundRequest struct {
	Service    string            `json:"service"`
	Method     string            `json:"method"`
	Path       string            `json:"path"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       any               `json:"body,omitempty"`
	BodyText   string            `json:"body_text,omitempty"`
	BodyBase64 string            `json:"body_base64,omitempty"`
}

// OutboundResponse is returned by Context.Fetch.
type OutboundResponse struct {
	Status       int               `json:"status"`
	Headers      map[string]string `json:"headers,omitempty"`
	MultiHeaders [][2]string       `json:"multi_headers,omitempty"`
	Body         json.RawMessage   `json:"body,omitempty"`
	BodyBase64   string            `json:"body_base64,omitempty"`
}

// OutboundStreamMeta contains metadata returned by Context.FetchStreamOpen.
type OutboundStreamMeta struct {
	StreamID uint64            `json:"stream_id"`
	Status   int               `json:"status"`
	Headers  map[string]string `json:"headers,omitempty"`
}

// OutboundStream reads and closes a streaming outbound HTTP response.
type OutboundStream struct {
	Meta   OutboundStreamMeta
	caller hostCaller
	closed bool
}

// Read reads the next chunk (up to maxBytes). Returns (nil, true, nil) at EOF.
func (s *OutboundStream) Read(maxBytes int) ([]byte, bool, error) {
	if s.closed {
		return nil, true, nil
	}
	if maxBytes <= 0 {
		maxBytes = 64 * 1024
	}
	raw, err := s.caller("fetch.stream.read", map[string]any{
		"stream_id": s.Meta.StreamID,
		"max_bytes": maxBytes,
	})
	if err != nil {
		return nil, false, err
	}
	var chunk struct {
		Done        bool   `json:"done"`
		ChunkBase64 string `json:"chunk_base64"`
	}
	if err := json.Unmarshal(raw, &chunk); err != nil {
		return nil, false, err
	}
	if chunk.Done {
		s.closed = true
		return nil, true, nil
	}
	data, err := base64.StdEncoding.DecodeString(chunk.ChunkBase64)
	if err != nil {
		return nil, false, err
	}
	return data, false, nil
}

// Close explicitly closes the upstream response stream.
func (s *OutboundStream) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	_, err := s.caller("fetch.stream.close", map[string]any{"stream_id": s.Meta.StreamID})
	return err
}

// Bytes decodes BodyBase64 if present.
func (r OutboundResponse) Bytes() ([]byte, error) {
	if r.BodyBase64 == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(r.BodyBase64)
}

// HandlerFunc is a `bebox` route or internal function handler.
type HandlerFunc func(req *Request, ctx *Context) (Response, error)

var (
	regMu    sync.RWMutex
	registry = map[string]HandlerFunc{}
)

// Handle registers a named handler matching `handler = "file.wasm#<name>"` or
// `handler = "worker.go#<name>"` in `bebox.toml`.
func Handle(name string, fn HandlerFunc) {
	regMu.Lock()
	defer regMu.Unlock()
	registry[name] = fn
}

func lookupHandler(name string) (HandlerFunc, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	fn, ok := registry[name]
	return fn, ok
}

type hostCaller func(op string, arg any) (json.RawMessage, error)

// Context exposes `bebox` capabilities (`State`, `SQL`, `Blobs`, `WS`, `Jobs`, `Workflows`, `Workflow`, `MultiCommit`, `Fetch`, `FetchAll`, `Call`, `Journal`, `NowMs`, `RandU64`, `Log`).
type Context struct {
	RequestID string
	State     StateClient
	SQL       SQLClient
	Blobs     BlobsClient
	WS        WsClient
	Jobs      JobsClient
	Workflows WorkflowsClient
	Workflow  WorkflowRunContext
	caller    hostCaller
}

func newContext(requestID string, caller hostCaller) *Context {
	return &Context{
		RequestID: requestID,
		State:     StateClient{caller: caller},
		SQL:       SQLClient{caller: caller},
		Blobs:     BlobsClient{caller: caller},
		WS:        WsClient{caller: caller},
		Jobs:      JobsClient{caller: caller},
		Workflows: WorkflowsClient{caller: caller},
		Workflow:  WorkflowRunContext{caller: caller},
		caller:    caller,
	}
}

// StateClient provides typed access to embedded/clustered `[state]` (`dimedb`).
type StateClient struct {
	caller hostCaller
}

func (s StateClient) Get(table string, key any, dst any) (bool, error) {
	raw, err := s.caller("state.get", map[string]any{"table": table, "key": key})
	if err != nil {
		return false, err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return false, nil
	}
	if dst != nil {
		if err := json.Unmarshal(raw, dst); err != nil {
			return false, err
		}
	}
	return true, nil
}

func (s StateClient) List(table string, after any, limit int) (json.RawMessage, error) {
	return s.caller("state.list", map[string]any{"table": table, "after": after, "limit": limit})
}

func (s StateClient) Find(table, index string, value any, limit int) (json.RawMessage, error) {
	return s.caller("state.find", map[string]any{"table": table, "index": index, "value": value, "limit": limit})
}

func (s StateClient) Call(command string, requestID any, args any) (json.RawMessage, error) {
	return s.caller("state.call", map[string]any{
		"command":    command,
		"request_id": requestID,
		"args":       args,
	})
}

func (s StateClient) Lookup(requestID any) (json.RawMessage, error) {
	return s.caller("state.lookup", map[string]any{"request_id": requestID})
}

// SQLQueryResult holds the rows, columns, and physical plan returned by embedded `[sql]` (`rodedb`).
type SQLQueryResult struct {
	Columns      []string          `json:"columns"`
	Rows         []json.RawMessage `json:"rows"`
	RowsAffected uint64            `json:"rows_affected"`
	Plan         string            `json:"plan"`
}

// SQLClient provides access to embedded/clustered `[sql]` (`rodedb`) SQL, JSONB,
// BM25 full-text, and vector search with automatic surgical ReadSet tracking.
type SQLClient struct {
	caller hostCaller
}

func (s SQLClient) Query(sql string, params ...any) (SQLQueryResult, error) {
	if params == nil {
		params = []any{}
	}
	raw, err := s.caller("sql.query", map[string]any{"sql": sql, "params": params})
	if err != nil {
		return SQLQueryResult{}, err
	}
	var res SQLQueryResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return SQLQueryResult{}, err
	}
	return res, nil
}

func (s SQLClient) Exec(sql string, params ...any) (SQLQueryResult, error) {
	if params == nil {
		params = []any{}
	}
	raw, err := s.caller("sql.exec", map[string]any{"sql": sql, "params": params})
	if err != nil {
		return SQLQueryResult{}, err
	}
	var res SQLQueryResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return SQLQueryResult{}, err
	}
	return res, nil
}

// SQLTx is an open interactive `rodedb` SSI transaction created by SQLClient.Tx.
type SQLTx struct {
	txID   uint64
	caller hostCaller
}

func (t SQLTx) Query(sql string, params ...any) (SQLQueryResult, error) {
	if params == nil {
		params = []any{}
	}
	raw, err := t.caller("sql.tx.query", map[string]any{
		"tx_id":  t.txID,
		"sql":    sql,
		"params": params,
	})
	if err != nil {
		return SQLQueryResult{}, err
	}
	var res SQLQueryResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return SQLQueryResult{}, err
	}
	return res, nil
}

func (t SQLTx) Exec(sql string, params ...any) (SQLQueryResult, error) {
	return t.Query(sql, params...)
}

// Enqueue stages a durable `[[job]]` row in the transactional outbox, committed atomically with this transaction.
func (t SQLTx) Enqueue(queue string, payload any, delayMs uint64, dedupeKey string) (json.RawMessage, error) {
	args := map[string]any{
		"tx_id":    t.txID,
		"queue":    queue,
		"payload":  payload,
		"delay_ms": delayMs,
	}
	if dedupeKey != "" {
		args["dedupe_key"] = dedupeKey
	}
	return t.caller("sql.tx.enqueue", args)
}

// BlobsClient provides access to declared `[blobs.<name>]` object storage buckets.
type BlobsClient struct {
	caller hostCaller
}

func (b BlobsClient) Put(bucket, key string, data []byte, contentType string) (json.RawMessage, error) {
	args := map[string]any{
		"bucket":      bucket,
		"key":         key,
		"data_base64": base64.StdEncoding.EncodeToString(data),
	}
	if contentType != "" {
		args["content_type"] = contentType
	}
	return b.caller("blobs.put", args)
}

func (b BlobsClient) Get(bucket, key string) ([]byte, bool, error) {
	raw, err := b.caller("blobs.get", map[string]any{"bucket": bucket, "key": key})
	if err != nil {
		return nil, false, err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil, false, nil
	}
	var res struct {
		BodyBase64 string `json:"body_base64"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, false, err
	}
	data, err := base64.StdEncoding.DecodeString(res.BodyBase64)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func (b BlobsClient) Head(bucket, key string) (json.RawMessage, error) {
	return b.caller("blobs.head", map[string]any{"bucket": bucket, "key": key})
}

func (b BlobsClient) Delete(bucket, key string) (bool, error) {
	raw, err := b.caller("blobs.delete", map[string]any{"bucket": bucket, "key": key})
	if err != nil {
		return false, err
	}
	var ok bool
	err = json.Unmarshal(raw, &ok)
	return ok, err
}

func (b BlobsClient) List(bucket, prefix string) ([]string, error) {
	raw, err := b.caller("blobs.list", map[string]any{"bucket": bucket, "prefix": prefix})
	if err != nil {
		return nil, err
	}
	var keys []string
	if err := json.Unmarshal(raw, &keys); err != nil {
		return nil, err
	}
	return keys, nil
}

func (b BlobsClient) Presign(bucket, method, key string, expiresInSecs uint64) (json.RawMessage, error) {
	return b.caller("blobs.presign", map[string]any{
		"bucket":          bucket,
		"method":          method,
		"key":             key,
		"expires_in_secs": expiresInSecs,
	})
}

func (b BlobsClient) PresignGet(bucket, key string, expiresInSecs uint64) (json.RawMessage, error) {
	return b.Presign(bucket, "GET", key, expiresInSecs)
}

func (b BlobsClient) PresignPut(bucket, key string, expiresInSecs uint64) (json.RawMessage, error) {
	return b.Presign(bucket, "PUT", key, expiresInSecs)
}

// WsClient provides access to native `[[ws]]` WebSocket room pub/sub and messaging.
type WsClient struct {
	caller hostCaller
}

func (w WsClient) Send(data any) (bool, error) {
	raw, err := w.caller("ws.send", map[string]any{"conn_id": nil, "data": data, "is_binary": false})
	if err != nil {
		return false, err
	}
	var ok bool
	err = json.Unmarshal(raw, &ok)
	return ok, err
}

func (w WsClient) SendBytes(data []byte) (bool, error) {
	raw, err := w.caller("ws.send", map[string]any{
		"conn_id":   nil,
		"data":      base64.StdEncoding.EncodeToString(data),
		"is_binary": true,
	})
	if err != nil {
		return false, err
	}
	var ok bool
	err = json.Unmarshal(raw, &ok)
	return ok, err
}

func (w WsClient) SendTo(connID string, data any) (bool, error) {
	raw, err := w.caller("ws.send", map[string]any{"conn_id": connID, "data": data, "is_binary": false})
	if err != nil {
		return false, err
	}
	var ok bool
	err = json.Unmarshal(raw, &ok)
	return ok, err
}

func (w WsClient) Broadcast(room string, data any, excludeSelf bool) (int, error) {
	raw, err := w.caller("ws.broadcast", map[string]any{
		"room":         room,
		"data":         data,
		"is_binary":    false,
		"exclude_self": excludeSelf,
	})
	if err != nil {
		return 0, err
	}
	var n int
	err = json.Unmarshal(raw, &n)
	return n, err
}

func (w WsClient) BroadcastBytes(room string, data []byte, excludeSelf bool) (int, error) {
	raw, err := w.caller("ws.broadcast", map[string]any{
		"room":         room,
		"data":         base64.StdEncoding.EncodeToString(data),
		"is_binary":    true,
		"exclude_self": excludeSelf,
	})
	if err != nil {
		return 0, err
	}
	var n int
	err = json.Unmarshal(raw, &n)
	return n, err
}

func (w WsClient) Join(room string) (bool, error) {
	raw, err := w.caller("ws.join", map[string]any{"room": room})
	if err != nil {
		return false, err
	}
	var ok bool
	err = json.Unmarshal(raw, &ok)
	return ok, err
}

func (w WsClient) Leave(room string) (bool, error) {
	raw, err := w.caller("ws.leave", map[string]any{"room": room})
	if err != nil {
		return false, err
	}
	var ok bool
	err = json.Unmarshal(raw, &ok)
	return ok, err
}

func (w WsClient) Close(code uint16, reason string) (bool, error) {
	raw, err := w.caller("ws.close", map[string]any{"code": code, "reason": reason})
	if err != nil {
		return false, err
	}
	var ok bool
	err = json.Unmarshal(raw, &ok)
	return ok, err
}

// JobsClient provides access to durable `[[job]]` background queues.
type JobsClient struct {
	caller hostCaller
}

func (j JobsClient) Enqueue(queue string, payload any, delayMs uint64, dedupeKey string) (json.RawMessage, error) {
	args := map[string]any{
		"queue":    queue,
		"payload":  payload,
		"delay_ms": delayMs,
	}
	if dedupeKey != "" {
		args["dedupe_key"] = dedupeKey
	}
	return j.caller("jobs.enqueue", args)
}

func (j JobsClient) Get(id string) (json.RawMessage, error) {
	return j.caller("jobs.get", map[string]any{"id": id})
}

func (j JobsClient) Cancel(id string) (bool, error) {
	raw, err := j.caller("jobs.cancel", map[string]any{"id": id})
	if err != nil {
		return false, err
	}
	var ok bool
	err = json.Unmarshal(raw, &ok)
	return ok, err
}

// WorkflowsClient provides access to durable `[[workflow]]` runs.
type WorkflowsClient struct {
	caller hostCaller
}

func (w WorkflowsClient) Start(name string, input any, runID string) (json.RawMessage, error) {
	args := map[string]any{
		"name":  name,
		"input": input,
	}
	if runID != "" {
		args["id"] = runID
	}
	return w.caller("workflows.start", args)
}

func (w WorkflowsClient) Get(id string) (json.RawMessage, error) {
	return w.caller("workflows.get", map[string]any{"id": id})
}

func (w WorkflowsClient) Signal(id, event string, payload any) (json.RawMessage, error) {
	return w.caller("workflows.signal", map[string]any{
		"id":      id,
		"event":   event,
		"payload": payload,
	})
}

func (w WorkflowsClient) Cancel(id string) (bool, error) {
	raw, err := w.caller("workflows.cancel", map[string]any{"id": id})
	if err != nil {
		return false, err
	}
	var ok bool
	err = json.Unmarshal(raw, &ok)
	return ok, err
}

// WorkflowRunContext provides durable suspension helpers inside a `[[workflow]]` handler.
type WorkflowRunContext struct {
	caller hostCaller
}

func (w WorkflowRunContext) Sleep(step string, durationMs uint64) (json.RawMessage, error) {
	return w.caller("workflow.sleep", map[string]any{"step": step, "duration_ms": durationMs})
}

func (w WorkflowRunContext) WaitEvent(event string, timeoutMs *uint64) (json.RawMessage, error) {
	args := map[string]any{"event": event}
	if timeoutMs != nil {
		args["timeout_ms"] = *timeoutMs
	} else {
		args["timeout_ms"] = nil
	}
	return w.caller("workflow.wait_event", args)
}

// Tx runs fn inside an interactive SSI transaction (or write-capable CoW shadow overlay),
// automatically retrying up to 8 times on SSI OCC conflicts, committing on nil error,
// and rolling back on error or panic.
func (s SQLClient) Tx(fn func(tx SQLTx) error) error {
	for attempt := 0; attempt < 8; attempt++ {
		err := s.txOnce(fn)
		if err == nil {
			return nil
		}
		if strings.Contains(err.Error(), "[SSI_CONFLICT]") && attempt < 7 {
			continue
		}
		return err
	}
	return nil
}

func (s SQLClient) txOnce(fn func(tx SQLTx) error) (err error) {
	raw, err := s.caller("sql.tx.begin", map[string]any{})
	if err != nil {
		return err
	}
	var txID uint64
	if err := json.Unmarshal(raw, &txID); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.caller("sql.tx.rollback", map[string]any{"tx_id": txID})
		}
	}()
	if err := fn(SQLTx{txID: txID, caller: s.caller}); err != nil {
		return err
	}
	if _, err := s.caller("sql.tx.commit", map[string]any{"tx_id": txID}); err != nil {
		return err
	}
	committed = true
	return nil
}

// MultiCommit atomically executes a `[state]` (`dimedb`) command and, if accepted, commits BOTH
// the `[state]` mutation and `sql` in `[sql]` (`rodedb`) inside a single Raft log entry.
func (c *Context) MultiCommit(
	stateCommand string,
	requestID any,
	stateArgs any,
	sql string,
	sqlParams ...any,
) (json.RawMessage, error) {
	if sqlParams == nil {
		sqlParams = []any{}
	}
	return c.caller("multi_commit", map[string]any{
		"state_command": stateCommand,
		"request_id":    requestID,
		"state_args":    stateArgs,
		"sql":           sql,
		"sql_params":    sqlParams,
	})
}

// Fetch performs a host-authorized outbound call with credentials injected by the PKU vault.
func (c *Context) Fetch(req OutboundRequest) (OutboundResponse, error) {
	raw, err := c.caller("fetch", req)
	if err != nil {
		return OutboundResponse{}, err
	}
	var out OutboundResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return OutboundResponse{}, err
	}
	return out, nil
}

// FetchAll executes multiple declared `[outbound.<service>]` requests concurrently.
func (c *Context) FetchAll(reqs []OutboundRequest) ([]OutboundResponse, error) {
	raw, err := c.caller("fetch_all", map[string]any{"requests": reqs})
	if err != nil {
		return nil, err
	}
	var out []OutboundResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// FetchStreamOpen opens a streaming outbound response from a declared `[outbound.<service>]` endpoint.
func (c *Context) FetchStreamOpen(req OutboundRequest) (*OutboundStream, error) {
	raw, err := c.caller("fetch.stream.open", req)
	if err != nil {
		return nil, err
	}
	var meta OutboundStreamMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, err
	}
	return &OutboundStream{Meta: meta, caller: c.caller}, nil
}

// StreamStart begins streaming an HTTP response body to the client.
func (c *Context) StreamStart(status int, headers map[string]string) error {
	if status == 0 {
		status = 200
	}
	if headers == nil {
		headers = map[string]string{}
	}
	_, err := c.caller("stream.start", map[string]any{
		"status":  status,
		"headers": headers,
	})
	return err
}

// StreamWrite writes a UTF-8 text chunk to the active response stream.
func (c *Context) StreamWrite(chunk string) error {
	_, err := c.caller("stream.write", map[string]any{"chunk": chunk})
	return err
}

// StreamWriteBytes writes a raw binary chunk to the active response stream.
func (c *Context) StreamWriteBytes(data []byte) error {
	_, err := c.caller("stream.write", map[string]any{
		"chunk_base64": base64.StdEncoding.EncodeToString(data),
	})
	return err
}

// StreamClose finishes the active response stream.
func (c *Context) StreamClose() error {
	_, err := c.caller("stream.close", map[string]any{})
	return err
}

// Call invokes another in-process function declared in `[functions.*]` across languages.
func (c *Context) Call(name string, args any, dst any) error {
	raw, err := c.caller("call", map[string]any{"name": name, "args": args})
	if err != nil {
		return err
	}
	if dst != nil && len(raw) > 0 {
		return json.Unmarshal(raw, dst)
	}
	return nil
}

// NowMs returns the deterministic/wall clock timestamp in milliseconds.
func (c *Context) NowMs() (uint64, error) {
	raw, err := c.caller("now_ms", map[string]any{})
	if err != nil {
		return 0, err
	}
	var ms uint64
	err = json.Unmarshal(raw, &ms)
	return ms, err
}

// RandU64 returns a host-supplied random u64 (deterministic in `bebox sim`).
func (c *Context) RandU64() (uint64, error) {
	raw, err := c.caller("rand_u64", map[string]any{})
	if err != nil {
		return 0, err
	}
	var v uint64
	err = json.Unmarshal(raw, &v)
	return v, err
}

// Version returns the semantic version of the running `bebox` runtime binary (e.g. "0.3.0").
func (c *Context) Version() (string, error) {
	raw, err := c.caller("version", map[string]any{})
	if err != nil {
		return "", err
	}
	var v string
	err = json.Unmarshal(raw, &v)
	return v, err
}

// Journal runs `step` at-most-once per `ctx.RequestID`, persisting the JSON result in `SystemDb`.
func Journal[T any](c *Context, stepKey string, fn func() (T, error)) (T, error) {
	var zero T
	raw, err := c.caller("journal.get", map[string]any{
		"request_id": c.RequestID,
		"step":       stepKey,
	})
	if err == nil {
		var hit struct {
			Hit   bool            `json:"hit"`
			Value json.RawMessage `json:"value"`
		}
		if json.Unmarshal(raw, &hit) == nil && hit.Hit {
			var out T
			if err := json.Unmarshal(hit.Value, &out); err != nil {
				return zero, err
			}
			return out, nil
		}
	}
	val, err := fn()
	if err != nil {
		return zero, err
	}
	_, _ = c.caller("journal.put", map[string]any{
		"request_id": c.RequestID,
		"step":       stepKey,
		"value":      val,
	})
	return val, nil
}

// Log emits a structured host log entry.
func (c *Context) Log(level, message string) {
	_, _ = c.caller("log", map[string]any{"level": level, "message": message})
}

func dispatch(name string, req *Request, caller hostCaller) Response {
	fn, ok := lookupHandler(name)
	if !ok {
		return JSON(500, map[string]any{"error": fmt.Sprintf("unknown Go handler `%s`", name)})
	}
	ctx := newContext(req.RequestID, caller)
	resp, err := fn(req, ctx)
	if err != nil {
		return JSON(500, map[string]any{"error": err.Error()})
	}
	if resp.Status == 0 {
		resp.Status = 200
	}
	return resp
}

var errHostCallFailed = errors.New("bebox host_call returned null")
