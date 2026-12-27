//go:build linux

package probe

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

func TestDecodeRecords(t *testing.T) {
	want := agentEvent{TsNs: 1, Kind: recProcessCrash, Pid: 7, Sig: 11, ExitCode: 139, CgroupId: 1 << 40, Tid: 8}
	copy(want.Comm[:], "api")
	b := append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(&want)), unsafe.Sizeof(want))...)
	got, ok := decodeRecord(b)
	if !ok || got != want {
		t.Fatalf("got %+v", got)
	}
	if _, ok := decodeRecord(b[:len(b)-1]); ok {
		t.Fatal("short record accepted")
	}
	if _, _, ok := decodeCgroup(b); ok {
		t.Fatal("an event is not a cgroup record")
	}

	var c agentCgroupEvent
	c.Kind, c.CgroupId = recCgroupNew, 42
	c.Len = uint32(copy(c.Path[:], "/system.slice/api.service\x00"))
	rec := func() []byte { return unsafe.Slice((*byte)(unsafe.Pointer(&c)), unsafe.Sizeof(c)) }
	if id, p, ok := decodeCgroup(rec()); !ok || id != 42 || p != "/system.slice/api.service" {
		t.Fatalf("got %d %q %v", id, p, ok)
	}
	c.Len = uint32(len(c.Path)) // cut off by the kernel: the path cannot be trusted
	if _, p, ok := decodeCgroup(rec()); !ok || p != "" {
		t.Fatalf("truncated path used: %q", p)
	}
	for n := 0; n < 40; n++ {
		b := make([]byte, n)
		if n >= 12 {
			binary.NativeEndian.PutUint32(b[8:], recCgroupNew)
		}
		decodeCgroup(b) // must not panic
		decodeRecord(b)
	}
}
