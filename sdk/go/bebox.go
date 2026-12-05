// Package bebox provides the first-class Go SDK for `bebox` backends.
//
// Write handlers once and run them either:
//   - Tier 1A (in-process Wasmtime): `GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o handler.wasm .`
//   - Tier 3 (supervised native Go worker): `go build -o worker .` calling `bebox.ServeWorker()`
package bebox

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// Request is the portable HTTP/RPC request envelope passed into handlers.
type Request struct {
	RequestID string            `json:"request_id"`
	Method    string            `json:"method"`
	Path      string            `json:"path"`
	Params    map[string]any    `json:"params,omitempty"`
	Query     map[string]any    `json:"query,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      json.RawMessage   `json:"body,omitempty"`
	Auth      any               `json:"auth,omitempty"`
	Context   map[string]any    `json:"context,omitempty"`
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
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	JSON    any               `json:"json,omitempty"`
	Text    *string           `json:"text,omitempty"`
}

// JSON builds a JSON Response with the given HTTP status code.
func JSON(status int, payload any) Response {
	return Response{Status: status, JSON: payload}
}

// Text builds a plain-text Response with the given HTTP status code.
func Text(status int, body string) Response {
	return Response{Status: status, Text: &body}
}

// OutboundRequest describes a declared `[outbound.<service>]` HTTP request.
type OutboundRequest struct {
	Service string            `json:"service"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    any               `json:"body,omitempty"`
}

// OutboundResponse is returned by Context.Fetch.
type OutboundResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    json.RawMessage   `json:"body,omitempty"`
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

// Context exposes `bebox` capabilities (`State`, `SQL`, `MultiCommit`, `Fetch`, `Call`, `Journal`, `NowMs`, `RandU64`, `Log`).
type Context struct {
	RequestID string
	State     StateClient
	SQL       SQLClient
	caller    hostCaller
}

func newContext(requestID string, caller hostCaller) *Context {
	return &Context{
		RequestID: requestID,
		State:     StateClient{caller: caller},
		SQL:       SQLClient{caller: caller},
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

// Tx runs fn inside an interactive SSI transaction (or write-capable CoW shadow overlay),
// automatically retrying up to 8 times on SSI OCC conflicts, committing on nil error,
// and rolling back on error or panic.
func (s SQLClient) Tx(fn func(tx SQLTx) error) error {
	for attempt := 0; attempt < 8; attempt++ {
		err := s.txOnce(fn)
		if err == nil {
			return nil
		}
		if strings.Contains(strings.ToLower(err.Error()), "conflict") && attempt < 7 {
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
