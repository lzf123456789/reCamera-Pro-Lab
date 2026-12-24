package ipprobe

import (
	"context"
	"testing"
)

func TestParseRangeAndLoopbackScan(t *testing.T) {
	ips, err := ParseRange("192.168.8.0", "192.168.8.255", MaxProbeHosts)
	if err != nil || len(ips) != 256 {
		t.Fatalf("expected 256 ips, got len=%d err=%v", len(ips), err)
	}
	if _, err := ParseRange("192.168.8.10", "192.168.8.1", MaxProbeHosts); err == nil {
		t.Fatalf("expected error for reversed IP range")
	}
	if _, err := ParseRange("192.168.0.1", "192.168.10.1", MaxProbeHosts); err == nil {
		t.Fatalf("expected error for oversized IP range")
	}

	snap, err := Scan(context.Background(), Options{
		HostIP:  "127.0.0.1",
		StartIP: "127.0.0.1",
		EndIP:   "127.0.0.1",
		Workers: 1,
	}, nil)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if snap.Total != 1 || snap.OccupiedCount != 1 || snap.Items[0].Status != "occupied" || snap.Items[0].Label != "1" {
		t.Fatalf("expected 127.0.0.1 occupied with label \"1\", got: %+v", snap)
	}
}
