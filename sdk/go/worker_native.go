//go:build !wasip1

package bebox

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

type incomingMsg struct {
	Type    string          `json:"type"`
	Export  string          `json:"export"`
	Request *Request        `json:"request"`
	Ok      bool            `json:"ok"`
	Value   json.RawMessage `json:"value"`
	Error   string          `json:"error"`
}

// ServeWorker runs the Tier 3 supervised stdio NDJSON RPC loop for native Go workers.
func ServeWorker() error {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	ipcOut := os.Stdout
	os.Stdout = os.Stderr
	enc := json.NewEncoder(ipcOut)

	nativeCaller := func(op string, arg any) (json.RawMessage, error) {
		if err := enc.Encode(map[string]any{
			"type": "host_call",
			"op":   op,
			"arg":  arg,
		}); err != nil {
			return nil, err
		}
		if !scanner.Scan() {
			return nil, errors.New("EOF waiting for bebox host_result")
		}
		var res incomingMsg
		if err := json.Unmarshal(scanner.Bytes(), &res); err != nil {
			return nil, err
		}
		if !res.Ok {
			return nil, errors.New(res.Error)
		}
		return res.Value, nil
	}

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var msg incomingMsg
		if err := json.Unmarshal(line, &msg); err != nil {
			_ = enc.Encode(map[string]any{"type": "error", "error": fmt.Sprintf("invalid invoke JSON: %v", err)})
			continue
		}
		if msg.Type != "invoke" || msg.Request == nil {
			_ = enc.Encode(map[string]any{"type": "error", "error": "expected invoke message"})
			continue
		}
		resp := dispatch(msg.Export, msg.Request, nativeCaller)
		if err := enc.Encode(map[string]any{"type": "response", "response": resp}); err != nil {
			return err
		}
	}
	return scanner.Err()
}
