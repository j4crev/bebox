//go:build wasip1

package bebox

import (
	"encoding/json"
	"errors"
	"unsafe"
)

//go:wasmimport bebox host_call
func wasmHostCall(opPtr, opLen, argPtr, argLen uint32) uint64

// Keep guest-allocated buffers rooted for the duration of a single handler call
// so the Go GC never reclaims memory while the Wasmtime host reads/writes it.
var pinnedBuffers [][]byte

//go:wasmexport bebox_alloc
func beboxAlloc(length uint32) uint32 {
	if length == 0 {
		length = 1
	}
	buf := make([]byte, length)
	pinnedBuffers = append(pinnedBuffers, buf)
	return uint32(uintptr(unsafe.Pointer(&buf[0])))
}

//go:wasmexport bebox_reset
func beboxReset() {
	clear(pinnedBuffers)
	pinnedBuffers = pinnedBuffers[:0]
}

//go:wasmexport bebox_handle
func beboxHandle(hPtr, hLen, reqPtr, reqLen uint32) uint64 {
	name := string(readLinear(hPtr, hLen))
	reqBytes := readLinear(reqPtr, reqLen)
	var req Request
	if err := json.Unmarshal(reqBytes, &req); err != nil {
		return writeLinearJSON(JSON(400, map[string]any{"error": "invalid request JSON: " + err.Error()}))
	}

	resp := dispatch(name, &req, wasmCallHost)
	return writeLinearJSON(resp)
}

func wasmCallHost(op string, arg any) (json.RawMessage, error) {
	opBytes := []byte(op)
	argBytes, err := json.Marshal(arg)
	if err != nil {
		return nil, err
	}
	var opPtr, argPtr uint32
	if len(opBytes) > 0 {
		opPtr = uint32(uintptr(unsafe.Pointer(&opBytes[0])))
	}
	if len(argBytes) > 0 {
		argPtr = uint32(uintptr(unsafe.Pointer(&argBytes[0])))
	}
	packed := wasmHostCall(opPtr, uint32(len(opBytes)), argPtr, uint32(len(argBytes)))
	if packed == 0 {
		return nil, errHostCallFailed
	}
	resPtr := uint32(packed >> 32)
	resLen := uint32(packed & 0xFFFF_FFFF)
	raw := readLinear(resPtr, resLen)
	var env struct {
		Ok  json.RawMessage `json:"ok"`
		Err string          `json:"err"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if env.Err != "" {
		return nil, errors.New(env.Err)
	}
	return env.Ok, nil
}

func readLinear(ptr, length uint32) []byte {
	if length == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(uintptr(ptr))), length)
}

func writeLinearJSON(v any) uint64 {
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte(`{"status":500,"json":{"error":"marshal failed"}}`)
	}
	pinnedBuffers = append(pinnedBuffers, b)
	ptr := uint32(uintptr(unsafe.Pointer(&b[0])))
	return (uint64(ptr) << 32) | uint64(len(b))
}
