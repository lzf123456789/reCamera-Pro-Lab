package orchestrator

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"recamera-ota-engine/internal/netif"
)

func TestCredentialsAndFirmwareSelectionNoDeadlock(t *testing.T) {
	o := New()
	_, unsub := o.Subscribe()
	defer unsub()

	dev, err := o.AddManualDevice("192.168.8.120", 443, true)
	if err != nil {
		t.Fatalf("AddManualDevice failed: %v", err)
	}

	// Previously deadlocked due to holding o.mu.Lock() across o.notify()
	if err := o.SetDeviceCredentials(dev.MAC, "admin", "Secret@123"); err != nil {
		t.Fatalf("SetDeviceCredentials failed: %v", err)
	}
	snap := o.Snapshot()
	if len(snap.Devices) != 1 || !snap.Devices[0].HasCustomPasswd {
		t.Fatalf("expected custom password to be saved: %+v", snap.Devices)
	}

	// Also test firmware load + switch by MD5 without deadlock
	tarPath := filepath.Join(t.TempDir(), "update_ota.tar")
	f, err := os.Create(tarPath)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	for name, body := range map[string]string{
		"boot.img":         "boot",
		"rootfs.img":       "rootfs",
		"RK_OTA_update.sh": "#!/bin/sh\n",
	} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = f.Close()

	pkg, err := o.LoadFirmware(tarPath, "V1.3.2")
	if err != nil || !pkg.Valid {
		t.Fatalf("LoadFirmware failed: %v %+v", err, pkg)
	}
	if err := o.SelectFirmwareByMD5(pkg.MD5); err != nil {
		t.Fatalf("SelectFirmwareByMD5 failed: %v", err)
	}
}

func TestConcurrencyLimits(t *testing.T) {
	o := New()
	if snap := o.Snapshot(); snap.Concurrency != DefaultWiredConcurrency || snap.MaxConcurrency != MaxWiredConcurrency {
		t.Fatalf("unexpected default concurrency=%d max=%d", snap.Concurrency, snap.MaxConcurrency)
	}

	// Wired upper bound (20) and lower bound (1)
	if actual, maxC, clamped := o.SetConcurrency(99); actual != MaxWiredConcurrency || maxC != MaxWiredConcurrency || !clamped {
		t.Fatalf("expected clamp to %d, got actual=%d max=%d clamped=%v", MaxWiredConcurrency, actual, maxC, clamped)
	}
	if actual, maxC, clamped := o.SetConcurrency(0); actual != MinConcurrency || maxC != MaxWiredConcurrency || !clamped {
		t.Fatalf("expected clamp to %d, got actual=%d max=%d clamped=%v", MinConcurrency, actual, maxC, clamped)
	}
	if actual, _, clamped := o.SetConcurrency(15); actual != 15 || clamped {
		t.Fatalf("expected unclamped 15, got actual=%d clamped=%v", actual, clamped)
	}

	// Wireless NIC cap (5)
	o.mu.Lock()
	o.selectedIface = &netif.InterfaceInfo{Name: "wlan0", IP: "192.168.8.10", IsWireless: true}
	o.mu.Unlock()
	if snap := o.Snapshot(); snap.MaxConcurrency != MaxWirelessConcurrency {
		t.Fatalf("expected wireless max=%d, got %d", MaxWirelessConcurrency, snap.MaxConcurrency)
	}
	if actual, maxC, clamped := o.SetConcurrency(12); actual != MaxWirelessConcurrency || maxC != MaxWirelessConcurrency || !clamped {
		t.Fatalf("expected wireless clamp to %d, got actual=%d max=%d clamped=%v", MaxWirelessConcurrency, actual, maxC, clamped)
	}
}

func TestConfigLibraryLifecycleNoDeadlock(t *testing.T) {
	o := New()
	_, unsub := o.Subscribe()
	defer unsub()

	cfgPath := filepath.Join(t.TempDir(), "config.tar")
	f, err := os.Create(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	ini := "[network.ethernet]\nmethod = static\naddress = 192.168.8.99\n"
	_ = tw.WriteHeader(&tar.Header{Name: "./rkipc.ini", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(ini)), Format: tar.FormatGNU})
	_, _ = tw.Write([]byte(ini))
	_ = tw.Close()
	_ = f.Close()

	rec, err := o.LoadConfig(cfgPath, "192.168.8.136", "22:e5:3c:5e:1e:b8", "V1.3.1")
	if err != nil || !rec.Valid || !rec.HasStaticIP {
		t.Fatalf("LoadConfig failed: err=%v rec=%+v", err, rec)
	}
	if err := o.SelectConfigByMD5(rec.MD5); err != nil {
		t.Fatalf("SelectConfigByMD5 failed: %v", err)
	}
	if got, ok := o.GetConfigByMD5(rec.MD5); !ok || got.StaticIP != "192.168.8.99" {
		t.Fatalf("GetConfigByMD5 unexpected: ok=%v got=%+v", ok, got)
	}
	o.RemoveConfigs([]string{rec.MD5})
	if snap := o.Snapshot(); len(snap.ConfigLibrary) != 0 || snap.Config != nil {
		t.Fatalf("expected empty config library after remove, got %+v", snap.ConfigLibrary)
	}
}

func TestPasswordTemplateExportAndParse(t *testing.T) {
	o := New()
	_, unsub := o.Subscribe()
	defer unsub()

	dev, err := o.AddManualDevice("192.168.8.141", 443, true)
	if err != nil {
		t.Fatal(err)
	}

	// Export pre-filled template for existing IP
	csvBytes := o.ExportPasswordTemplateCSV([]string{dev.MAC}, false)
	if len(csvBytes) == 0 || !bytes.Contains(csvBytes, []byte("192.168.8.141")) {
		t.Fatalf("expected exported CSV to contain 192.168.8.141, got %q", string(csvBytes))
	}

	// Export empty template
	emptyCSV := o.ExportPasswordTemplateCSV(nil, true)
	if !bytes.Contains(emptyCSV, []byte("IP地址")) {
		t.Fatalf("expected header in empty CSV template")
	}

	// Parse a filled template with 1 existing IP, 1 new IP, and 1 weak password row
	filled := "\xef\xbb\xbfIP地址,端口,MAC,SN,用户名,原密码,新密码\n" +
		"192.168.8.141,443,,,admin,Old@1234,New@5678\n" +
		"192.168.8.199,443,,,admin,Old@9999,Abc#2026\n" +
		"192.168.8.200,443,,,admin,Old@1111,12345\n"
	sum, err := o.LoadPasswordTemplateCSV("pwd.csv", []byte(filled))
	if err != nil {
		t.Fatalf("LoadPasswordTemplateCSV failed: %v", err)
	}
	if sum.TotalRows != 3 || sum.ValidRows != 2 || sum.InvalidRows != 1 || sum.NewDeviceRows != 1 {
		t.Fatalf("unexpected template summary: %+v", sum)
	}
	if !sum.Rows[0].InDeviceList || sum.Rows[1].InDeviceList {
		t.Fatalf("unexpected InDeviceList flags: %+v", sum.Rows)
	}
}

func TestIPTemplateAndSequentialAllocation(t *testing.T) {
	o := New()
	_, unsub := o.Subscribe()
	defer unsub()

	dev, err := o.AddManualDevice("192.168.8.141", 443, true)
	if err != nil {
		t.Fatal(err)
	}

	csvBytes := o.ExportIPTemplateCSV([]string{dev.MAC}, false)
	if !bytes.Contains(csvBytes, []byte("192.168.8.141")) || !bytes.Contains(csvBytes, []byte("目标IP地址")) {
		t.Fatalf("unexpected exported IP template CSV: %q", string(csvBytes))
	}

	// Valid static + valid dhcp + duplicate target IP + bad subnet gateway
	filled := "\xef\xbb\xbf原IP地址,端口,MAC,SN,目标模式(static/dhcp),目标IP地址,子网掩码,网关,DNS1,DNS2\n" +
		"192.168.8.141,443,,,static,192.168.8.151,255.255.255.0,192.168.8.1,192.168.8.1,114.114.114.114\n" +
		"192.168.8.142,443,,,dhcp,,,,,\n" +
		"192.168.8.143,443,,,static,192.168.8.151,255.255.255.0,192.168.8.1,,\n" +
		"192.168.8.144,443,,,static,192.168.8.155,255.255.255.0,192.168.9.1,,\n"
	sum, err := o.LoadIPTemplateCSV("ip.csv", []byte(filled))
	if err != nil {
		t.Fatalf("LoadIPTemplateCSV failed: %v", err)
	}
	if sum.TotalRows != 4 || sum.ValidRows != 2 || sum.InvalidRows != 2 || sum.NewDeviceRows != 1 {
		t.Fatalf("unexpected IP template summary: %+v", sum)
	}
	if !sum.Rows[0].InDeviceList || sum.Rows[1].InDeviceList {
		t.Fatalf("unexpected InDeviceList flags: %+v", sum.Rows)
	}

	// Sequential IP allocator skips gateway and host IP cleanly
	ips, err := AllocateSequentialIPs("192.168.8.1", "255.255.255.0", "192.168.8.1", "192.168.8.3", 3)
	if err != nil {
		t.Fatalf("AllocateSequentialIPs failed: %v", err)
	}
	want := []string{"192.168.8.2", "192.168.8.4", "192.168.8.5"}
	for i := range want {
		if ips[i] != want[i] {
			t.Fatalf("expected %v, got %v", want, ips)
		}
	}
}

func TestNameTemplateAndSequenceGeneration(t *testing.T) {
	o := New()
	_, unsub := o.Subscribe()
	defer unsub()

	dev, err := o.AddManualDevice("192.168.8.141", 443, true)
	if err != nil {
		t.Fatal(err)
	}

	csvBytes := o.ExportNameTemplateCSV([]string{dev.MAC}, false)
	if !bytes.Contains(csvBytes, []byte("192.168.8.141")) || !bytes.Contains(csvBytes, []byte("reCamera Pro")) {
		t.Fatalf("expected exported name CSV to contain IP and default name reCamera Pro, got %q", string(csvBytes))
	}

	filled := "\xef\xbb\xbfIP地址,端口,MAC,SN,当前名称,新名称\n" +
		"192.168.8.141,443,,,reCamera Pro,A栋-东门-01\n" +
		"192.168.8.142,443,,,reCamera Pro,A栋-西门-02\n" +
		"192.168.8.143,443,,,reCamera Pro,\n"
	sum, err := o.LoadNameTemplateCSV("names.csv", []byte(filled))
	if err != nil {
		t.Fatalf("LoadNameTemplateCSV failed: %v", err)
	}
	if sum.TotalRows != 3 || sum.ValidRows != 2 || sum.InvalidRows != 1 || sum.NewDeviceRows != 1 {
		t.Fatalf("unexpected name template summary: %+v", sum)
	}

	seq, err := GenerateSequentialNames("东门-", 1, 2, 3)
	if err != nil {
		t.Fatalf("GenerateSequentialNames failed: %v", err)
	}
	if seq[0] != "东门-01" || seq[1] != "东门-02" || seq[2] != "东门-03" {
		t.Fatalf("unexpected sequential names: %v", seq)
	}
}
