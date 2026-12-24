package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"recamera-ota-engine/internal/discovery"
	"recamera-ota-engine/internal/netif"
	"recamera-ota-engine/internal/orchestrator"
	"recamera-ota-engine/internal/server"
)

func main() {
	sidecar := flag.Bool("sidecar", false, "Run in Rust Tauri sidecar mode (prints JSON port to stdout and exits when stdin closes)")
	bind := flag.String("bind", "127.0.0.1:0", "Local loopback listen address")
	headless := flag.Bool("no-window", false, "Run local HTTP server without opening a desktop window")
	mcastPort := flag.Int("mcast-port", discovery.DefaultMulticastPort, "UDP multicast discovery port")

	// CLI automation flags
	listIfaces := flag.Bool("list-ifaces", false, "List selectable local IPv4 interfaces and exit")
	cliNIC := flag.String("nic", "", "CLI mode: local interface name or IP")
	cliScan := flag.Bool("scan", false, "CLI mode: scan devices on --nic and print JSON")
	cliIPRange := flag.String("ip-range", "", "CLI mode: optional cross-subnet unicast IP range, e.g. 192.168.1.1-192.168.1.254")
	cliMulticast := flag.Bool("multicast", true, "CLI mode: enable current-subnet UDP multicast discovery")
	cliFirmware := flag.String("firmware", "", "CLI mode: path to update_ota.tar")
	cliTargetVer := flag.String("target-version", "", "CLI mode: expected target firmware version")
	cliUser := flag.String("user", "admin", "CLI mode: admin username")
	cliPasswd := flag.String("password", "", "CLI mode: admin password")
	cliConcurrency := flag.Int("concurrency", orchestrator.DefaultWiredConcurrency, "CLI mode: max concurrent flashing workers (wired 1-20, wifi 1-5)")
	cliMACs := flag.String("macs", "", "CLI mode: comma-separated MACs (empty = all same-subnet active devices)")
	cliSyncTrigger := flag.Bool("sync-trigger", false, "CLI mode: trigger /system/recovery simultaneously after all uploads reach READY")

	flag.Parse()

	if *listIfaces {
		ifaces, err := netif.ListIPv4Interfaces()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(ifaces)
		return
	}

	orch := orchestrator.New()
	orch.SetMulticastPort(*mcastPort)

	if *cliScan || *cliFirmware != "" {
		if *cliIPRange != "" {
			parts := strings.Split(*cliIPRange, "-")
			if len(parts) != 2 {
				fmt.Fprintln(os.Stderr, "error: --ip-range must be formatted as startIP-endIP")
				os.Exit(1)
			}
			if err := orch.SetSearchConfig(orchestrator.SearchConfig{
				EnableMulticast: *cliMulticast,
				EnableIPRange:   true,
				StartIP:         parts[0],
				EndIP:           parts[1],
			}); err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
		}
		os.Exit(runCLI(orch, *cliNIC, *cliFirmware, *cliTargetVer, *cliUser, *cliPasswd, *cliConcurrency, *cliMACs, *cliSyncTrigger))
	}

	srv := server.New(orch)
	addr, err := srv.Start(*bind)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to start local engine: %v\n", err)
		os.Exit(1)
	}
	urlStr := "http://" + addr

	if *sidecar {
		b, _ := json.Marshal(map[string]any{"url": urlStr, "addr": addr})
		fmt.Println(string(b))
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			close(done)
		}()
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		select {
		case <-done:
		case <-sigCh:
		}
		_ = srv.Shutdown(context.Background())
		return
	}

	if *headless {
		fmt.Printf("reCameraPro Lab headless engine listening on %s\n", urlStr)
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		_ = srv.Shutdown(context.Background())
		return
	}

	// Default: open native desktop application window (Windows WebView2)
	if err := runDesktopWindow(urlStr); err != nil {
		// If fallback browser/app mode was used, keep engine alive until interrupt
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
	}
	_ = srv.Shutdown(context.Background())
}

func runCLI(orch *orchestrator.Orchestrator, nic, fwPath, targetVer, user, passwd string, concurrency int, macCSV string, syncTrigger bool) int {
	if nic == "" {
		fmt.Fprintln(os.Stderr, "error: --nic is required in CLI mode")
		return 1
	}
	if _, err := orch.SelectInterface(nic); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	devs, err := orch.Scan(ctx)
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
		return 1
	}

	if fwPath == "" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(devs)
		return 0
	}

	pkg, err := orch.LoadFirmware(fwPath, targetVer)
	if err != nil || !pkg.Valid {
		fmt.Fprintf(os.Stderr, "firmware invalid: %v %s\n", err, func() string {
			if pkg != nil {
				return pkg.ValidationError
			}
			return ""
		}())
		return 1
	}

	orch.SetConcurrency(concurrency)
	orch.SetGlobalCredentials(user, passwd)

	var targets []string
	if strings.TrimSpace(macCSV) != "" {
		for _, m := range strings.Split(macCSV, ",") {
			if m = strings.TrimSpace(m); m != "" {
				targets = append(targets, m)
			}
		}
	} else {
		for _, d := range devs {
			if d.Reachable && !d.BFirst {
				targets = append(targets, d.MAC)
			}
		}
	}

	if err := orch.StartStagePush(targets, syncTrigger); err != nil {
		fmt.Fprintf(os.Stderr, "push error: %v\n", err)
		return 1
	}

	for {
		snap := orch.Snapshot()
		if !snap.Busy && (snap.Phase == "ready_to_reboot" || snap.Phase == "done" || snap.Phase == "cancelled") {
			if !syncTrigger || snap.Phase == "done" || snap.Phase == "cancelled" {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				_ = enc.Encode(snap.Devices)
				return 0
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
}
