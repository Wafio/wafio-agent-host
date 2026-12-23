//go:build linux

package integration

import (
	"net"
	"testing"
	"time"

	"github.com/wafio/wafio-agent-host/internal/ebpf"
)

// TestVMScenarioForgedScanSparesPeer sends a port scan with the address of a peer this
// host has a connection to: the peer's data keeps arriving, and the scan is
// counted.
func TestVMScenarioForgedScanSparesPeer(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	n := newLabNet(t)
	m := startLabFirewall(t, n, ebpf.ComputeMapSizes(0.001, labCPUs(t)), "scan")
	if err := m.UpdateGlobalConfig(ebpf.GlobalConfigAPI{Enabled: true, EnableConntrack: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.UpdatePortScanConfig(ebpf.PortScanConfigAPI{Enabled: true, WindowMs: 60000, MaxUniquePorts: 10, DropOnDetect: true}); err != nil {
		t.Fatal(err)
	}
	server := net.JoinHostPort(n.peerAddr.String(), "18443")
	n.send("push %s", server)
	n.expect("push-listening", 5*time.Second)
	c, err := net.DialTimeout("tcp", server, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	n.expect("push-accepted", 5*time.Second)

	n.send("abuse scan %s:1000 %s 200 1000", n.hostAddr, n.peerAddr)
	n.expect("abuse sent=", 10*time.Second)
	n.send("pushnow")
	n.expect("pushed 1", 5*time.Second)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 16)); err != nil {
		t.Errorf("data of the open connection after the scan: %v", err)
	}
	metrics, err := m.ReadMetrics()
	if err != nil {
		t.Fatal(err)
	}
	if metrics.PortScanDrops == 0 {
		t.Error("the scan was not dropped")
	}
}
