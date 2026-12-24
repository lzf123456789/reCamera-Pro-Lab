//go:build !windows

package ipprobe

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

func readLocalARPHints() map[string]bool {
	out := make(map[string]bool)
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		// Flag 0x2 = complete ARP entry, MAC not all-zeros
		if fields[2] == "0x2" && fields[3] != "00:00:00:00:00:00" {
			out[fields[0]] = true
		}
	}
	return out
}

func probePlatformARPOrPing(ctx context.Context, _ string, targetIP string, arpHints map[string]bool) (bool, string) {
	if ok, reason := probePlatformPingOnly(ctx, targetIP); ok {
		return true, reason
	}
	if arpHints != nil && arpHints[targetIP] {
		return true, "ARP"
	}
	return false, ""
}

func probePlatformPingOnly(ctx context.Context, targetIP string) (bool, string) {
	pctx, cancel := context.WithTimeout(ctx, 450*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(pctx, "ping", "-c", "1", "-W", "1", targetIP)
	if err := cmd.Run(); err == nil {
		return true, "ICMP"
	}
	return false, ""
}
