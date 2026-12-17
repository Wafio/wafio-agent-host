package ebpf

import (
	"errors"
	"strings"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
)

// listStoreErrors makes single calls of the fake store fail.
type listStoreErrors struct {
	*fakeListStore
	list, put, del error
}

func (s listStoreErrors) ListBlocklist(limit int) ([]BlocklistEntry, error) {
	if s.list != nil {
		return nil, s.list
	}
	return s.fakeListStore.ListBlocklist(limit)
}

func (s listStoreErrors) AddToBlocklist(ip string, ttl time.Duration) error {
	if s.put != nil {
		return s.put
	}
	return s.fakeListStore.AddToBlocklist(ip, ttl)
}

func (s listStoreErrors) RemoveFromBlocklist(ip string) error {
	if s.del != nil {
		return s.del
	}
	return s.fakeListStore.RemoveFromBlocklist(ip)
}

func TestReplaceIPListsStoreErrors(t *testing.T) {
	boom := errors.New("boom")
	now := time.Now()

	err := ReplaceIPLists(listStoreErrors{fakeListStore: newFakeListStore(), list: boom}, IPListUpdate{Block: []BlocklistEntry{}}, now)
	if err != boom {
		t.Fatalf("a failed list read: %v", err)
	}

	err = ReplaceIPLists(listStoreErrors{fakeListStore: newFakeListStore(), put: boom}, IPListUpdate{Block: []BlocklistEntry{{IP: "192.0.2.1"}}}, now)
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), "blocklist (IPv4) 192.0.2.1: boom") {
		t.Fatalf("a failed write: %v", err)
	}

	stale := newFakeListStore()
	stale.lists["block"]["192.0.2.5"] = time.Time{}
	err = ReplaceIPLists(listStoreErrors{fakeListStore: stale, del: boom}, IPListUpdate{Block: []BlocklistEntry{}}, now)
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), "blocklist (IPv4) 192.0.2.5: boom") {
		t.Fatalf("a failed removal: %v", err)
	}

	gone := newFakeListStore()
	gone.lists["block"]["192.0.2.5"] = time.Time{}
	if err := ReplaceIPLists(listStoreErrors{fakeListStore: gone, del: cebpf.ErrKeyNotExist}, IPListUpdate{Block: []BlocklistEntry{}}, now); err != nil {
		t.Fatalf("an entry that vanished meanwhile is not an error: %v", err)
	}
}
