package proc

import (
	"os"
	"testing"
)

func TestReadCPUOwnProcess(t *testing.T) {
	c, err := ReadCPU(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if c.Total() == 0 {
		t.Skip("no CPU time accounted yet")
	}
}

func TestReadMemOwnProcess(t *testing.T) {
	m, err := ReadMem(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if m.RSSKB == 0 || m.HWMKB < m.RSSKB || m.Threads == 0 {
		t.Fatalf("implausible memory reading: %+v", m)
	}
}

func TestReadSteal(t *testing.T) {
	if _, err := ReadSteal(); err != nil {
		t.Fatal(err)
	}
}
