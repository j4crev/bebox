package bebox

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestSQLClientAndMultiCommit(t *testing.T) {
	var ops []string
	caller := func(op string, arg any) (json.RawMessage, error) {
		ops = append(ops, op)
		switch op {
		case "sql.query", "sql.exec", "sql.tx.query":
			return json.RawMessage(`{"columns":["id","name"],"rows":[{"id":1,"name":"bolt"}],"rows_affected":1,"plan":"PrimaryPointLookup"}`), nil
		case "sql.tx.begin":
			return json.RawMessage(`42`), nil
		case "sql.tx.commit":
			return json.RawMessage(`{"committed":true,"seq":7}`), nil
		case "sql.tx.rollback":
			return json.RawMessage(`true`), nil
		case "multi_commit":
			return json.RawMessage(`{"committed":true,"raft_index":9,"state":{"outcome":"done"},"sql":{"rows_affected":1}}`), nil
		case "version":
			return json.RawMessage(`"0.3.0"`), nil
		default:
			return nil, errors.New("unexpected op: " + op)
		}
	}

	ctx := newContext("req-1", caller)

	qres, err := ctx.SQL.Query("SELECT id, name FROM items WHERE id = $1", 1)
	if err != nil {
		t.Fatalf("SQL.Query failed: %v", err)
	}
	if len(qres.Rows) != 1 || qres.Plan != "PrimaryPointLookup" {
		t.Fatalf("unexpected query result: %+v", qres)
	}

	if _, err := ctx.SQL.Exec("INSERT INTO items (id, name) VALUES ($1, $2)", 2, "nut"); err != nil {
		t.Fatalf("SQL.Exec failed: %v", err)
	}

	// Commit path
	if err := ctx.SQL.Tx(func(tx SQLTx) error {
		if _, err := tx.Exec("INSERT INTO items (id, name) VALUES ($1, $2)", 3, "washer"); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("SQL.Tx commit path failed: %v", err)
	}

	// Rollback-on-error path
	wantErr := errors.New("abort tx")
	if err := ctx.SQL.Tx(func(tx SQLTx) error {
		_, _ = tx.Exec("INSERT INTO items (id, name) VALUES ($1, $2)", 4, "never")
		return wantErr
	}); !errors.Is(err, wantErr) {
		t.Fatalf("expected rollback error, got: %v", err)
	}

	mcRaw, err := ctx.MultiCommit("Debit", "req-mc-1", map[string]any{"account": 1, "amount": 50}, "INSERT INTO orders (id) VALUES ($1)", 99)
	if err != nil {
		t.Fatalf("MultiCommit failed: %v", err)
	}
	var mc map[string]any
	if err := json.Unmarshal(mcRaw, &mc); err != nil || mc["committed"] != true {
		t.Fatalf("unexpected MultiCommit output: %s (%v)", string(mcRaw), err)
	}

	ver, err := ctx.Version()
	if err != nil || ver != "0.3.0" {
		t.Fatalf("unexpected Version output: %q (%v)", ver, err)
	}

	expectedOps := []string{
		"sql.query",
		"sql.exec",
		"sql.tx.begin",
		"sql.tx.query",
		"sql.tx.commit",
		"sql.tx.begin",
		"sql.tx.query",
		"sql.tx.rollback",
		"multi_commit",
		"version",
	}
	if len(ops) != len(expectedOps) {
		t.Fatalf("op count mismatch: got %v, want %v", ops, expectedOps)
	}
	for i, want := range expectedOps {
		if ops[i] != want {
			t.Fatalf("op[%d] = %q, want %q (all=%v)", i, ops[i], want, ops)
		}
	}
}

func TestStreamingAndMultiHeaders(t *testing.T) {
	var ops []string
	reads := 0
	caller := func(op string, arg any) (json.RawMessage, error) {
		ops = append(ops, op)
		switch op {
		case "fetch.stream.open":
			return json.RawMessage(`{"stream_id":9,"status":200,"headers":{"content-type":"text/plain"}}`), nil
		case "fetch.stream.read":
			reads++
			if reads == 1 {
				return json.RawMessage(`{"done":false,"chunk_base64":"aGVsbG8="}`), nil
			}
			return json.RawMessage(`{"done":true}`), nil
		case "fetch.stream.close", "stream.start", "stream.write", "stream.close":
			return json.RawMessage(`true`), nil
		default:
			return nil, errors.New("unexpected op: " + op)
		}
	}

	ctx := newContext("req-stream", caller)
	s, err := ctx.FetchStreamOpen(OutboundRequest{Service: "api", Method: "GET", Path: "/events"})
	if err != nil {
		t.Fatalf("FetchStreamOpen failed: %v", err)
	}
	chunk, done, err := s.Read(1024)
	if err != nil || done || string(chunk) != "hello" {
		t.Fatalf("unexpected chunk: %q done=%v err=%v", chunk, done, err)
	}
	_, done, err = s.Read(1024)
	if err != nil || !done {
		t.Fatalf("expected EOF, got done=%v err=%v", done, err)
	}
	if err := ctx.StreamStart(200, map[string]string{"content-type": "text/plain"}); err != nil {
		t.Fatalf("StreamStart failed: %v", err)
	}
	if err := ctx.StreamWrite("hi "); err != nil {
		t.Fatalf("StreamWrite failed: %v", err)
	}
	if err := ctx.StreamWriteBytes([]byte("go")); err != nil {
		t.Fatalf("StreamWriteBytes failed: %v", err)
	}
	if err := ctx.StreamClose(); err != nil {
		t.Fatalf("StreamClose failed: %v", err)
	}

	resp := Text(200, "ok").AppendHeader("set-cookie", "a=1").AppendHeader("set-cookie", "b=2")
	if len(resp.MultiHeaders) != 2 {
		t.Fatalf("expected 2 multi headers, got %+v", resp.MultiHeaders)
	}
}
