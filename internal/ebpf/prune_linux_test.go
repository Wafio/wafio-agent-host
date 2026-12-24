package ebpf

import (
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

// A tick reads a bounded part of a detection map and the next one goes on from
// there.
func TestKernelPruneResumesAcrossTicks(t *testing.T) {
	_ = rlimit.RemoveMemlock()
	const live, idle = pruneVisitMax + 14000, 200
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 20, ValueSize: 16, MaxEntries: live + idle})
	if err != nil {
		t.Skipf("needs the right to create a map: %v", err)
	}
	defer m.Close()
	const now, window = uint64(1000), uint64(100)
	key, value := make([]byte, 20), make([]byte, 16)
	for i := range live + idle {
		binary.LittleEndian.PutUint32(key, uint32(i))
		start := now // live
		if i >= live {
			start = 1
		}
		binary.LittleEndian.PutUint64(value, start)
		if err := m.Put(key, value); err != nil {
			t.Fatal(err)
		}
	}
	count := func() (n int) {
		it := m.Iterate()
		var k, v []byte
		for it.Next(&k, &v) {
			n++
		}
		if err := it.Err(); err != nil {
			t.Fatal(err)
		}
		return n
	}
	st := &pruneState{m: m}
	if err := st.step(now, window); err != nil {
		t.Fatal(err)
	}
	if left := count() - live; left == 0 {
		t.Fatal("one tick read the whole map")
	}
	if err := st.step(now, window); err != nil {
		t.Fatal(err)
	}
	if got := count(); got != live {
		t.Fatalf("%d entries after two ticks, want the %d live ones", got, live)
	}
}
