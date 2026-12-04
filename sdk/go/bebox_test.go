package bebox

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestStoreClientAndMultiCommit(t *testing.T) {
	var ops []string
	caller := func(op string, arg any) (json.RawMessage, error) {
		ops = append(ops, op)
		switch op {
		case "store.query", "store.exec", "store.tx.query":
			return json.RawMessage(`{"columns":["id","name"],"rows":[{"id":1,"name":"bolt"}],"rows_affected":1,"plan":"PrimaryPointLookup"}`), nil
		case "store.tx.begin":
			return json.RawMessage(`42`), nil
		case "store.tx.commit":
			return json.RawMessage(`{"committed":true,"seq":7}`), nil
		case "store.tx.rollback":
			return json.RawMessage(`true`), nil
		case "multi_commit":
			return json.RawMessage(`{"committed":true,"raft_index":9,"db":{"outcome":"done"},"store":{"rows_affected":1}}`), nil
		default:
			return nil, errors.New("unexpected op: " + op)
		}
	}

	ctx := newContext("req-1", caller)

	qres, err := ctx.Store.Query("SELECT id, name FROM items WHERE id = $1", 1)
	if err != nil {
		t.Fatalf("Store.Query failed: %v", err)
	}
	if len(qres.Rows) != 1 || qres.Plan != "PrimaryPointLookup" {
		t.Fatalf("unexpected query result: %+v", qres)
	}

	if _, err := ctx.Store.Exec("INSERT INTO items (id, name) VALUES ($1, $2)", 2, "nut"); err != nil {
		t.Fatalf("Store.Exec failed: %v", err)
	}

	// Commit path
	if err := ctx.Store.Tx(func(tx StoreTx) error {
		if _, err := tx.Exec("INSERT INTO items (id, name) VALUES ($1, $2)", 3, "washer"); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("Store.Tx commit path failed: %v", err)
	}

	// Rollback-on-error path
	wantErr := errors.New("abort tx")
	if err := ctx.Store.Tx(func(tx StoreTx) error {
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

	expectedOps := []string{
		"store.query",
		"store.exec",
		"store.tx.begin",
		"store.tx.query",
		"store.tx.commit",
		"store.tx.begin",
		"store.tx.query",
		"store.tx.rollback",
		"multi_commit",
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
