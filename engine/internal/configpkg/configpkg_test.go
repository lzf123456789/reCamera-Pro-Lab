package configpkg

import (
	"archive/tar"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func makeTestConfigTar(t *testing.T, p string, entries map[string]string) {
	t.Helper()
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tw := tar.NewWriter(f)
	for name, body := range entries {
		hdr := &tar.Header{
			Name:     name,
			Typeflag: tar.TypeReg,
			Mode:     0o644,
			Size:     int64(len(body)),
			ModTime:  time.Now().Truncate(time.Second),
			Format:   tar.FormatGNU,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestInspectAndSanitizeStaticIP(t *testing.T) {
	dir := t.TempDir()
	staticTar := filepath.Join(dir, "config_static.tar")
	makeTestConfigTar(t, staticTar, map[string]string{
		"./rkipc.ini": "[video.0]\nwidth = 1920\n\n[network.ethernet]\nmethod = static\naddress = 192.168.8.200\nnetmask = 255.255.255.0\n",
		"./notify.json": `{"enabled":true}`,
	})

	info, err := Inspect(staticTar)
	if err != nil || !info.Valid {
		t.Fatalf("Inspect failed: err=%v info=%+v", err, info)
	}
	if !info.HasStaticIP || info.StaticIP != "192.168.8.200" || info.NetworkMethod != "static" {
		t.Fatalf("expected static IP detection, got %+v", info)
	}

	// Sanitize static -> dhcp
	outPath, outMD5, outSize, sanitized, err := PrepareForBatchImport(staticTar, true)
	if err != nil {
		t.Fatalf("PrepareForBatchImport failed: %v", err)
	}
	if !sanitized || outPath == staticTar || len(outMD5) != 32 || outSize <= 0 {
		t.Fatalf("expected sanitized output, got sanitized=%v path=%s md5=%s size=%d", sanitized, outPath, outMD5, outSize)
	}
	defer os.Remove(outPath)

	// Re-inspect sanitized archive: must be valid, dhcp, and contain no PAX headers
	after, err := Inspect(outPath)
	if err != nil || !after.Valid {
		t.Fatalf("Inspect sanitized failed: err=%v after=%+v", err, after)
	}
	if after.HasStaticIP || after.NetworkMethod != "dhcp" {
		t.Fatalf("expected dhcp after sanitize, got %+v", after)
	}
	if after.MD5 != outMD5 {
		t.Fatalf("md5 mismatch: %s != %s", after.MD5, outMD5)
	}

	// When stripStaticIP is false, must return original file untouched
	origPath, origMD5, _, sanitized2, err := PrepareForBatchImport(staticTar, false)
	if err != nil || sanitized2 || origPath != staticTar || origMD5 != info.MD5 {
		t.Fatalf("expected untouched archive when stripStaticIP=false")
	}

	// Real-world reCamera Pro layout: rkipc.ini has dhcp, while rknetd.ini & eth0_dns_mode have static!
	rknetdTar := filepath.Join(dir, "config_rknetd_static.tar")
	makeTestConfigTar(t, rknetdTar, map[string]string{
		"./rkipc.ini":            "[video.0]\nwidth = 1920\n\n[network.ethernet]\nmethod = dhcp\n",
		"./rknetd.ini":           "[network.ethernet]\nmethod                           = static\naddress                          = 192.168.8.188\nnetmask                          = 255.255.255.0\ngateway                          = 192.168.8.1\n",
		"./system/eth0_dns_mode": "static\n",
	})
	info2, err := Inspect(rknetdTar)
	if err != nil || !info2.Valid {
		t.Fatalf("Inspect rknetdTar failed: err=%v info=%+v", err, info2)
	}
	if !info2.HasStaticIP || info2.StaticIP != "192.168.8.188" || !info2.HasStaticDNS {
		t.Fatalf("expected rknetd static IP & DNS detection, got %+v", info2)
	}
	outPath2, outMD52, _, sanitized3, err := PrepareForBatchImport(rknetdTar, true)
	if err != nil || !sanitized3 {
		t.Fatalf("PrepareForBatchImport rknetdTar failed: sanitized=%v err=%v", sanitized3, err)
	}
	defer os.Remove(outPath2)
	after2, err := Inspect(outPath2)
	if err != nil || !after2.Valid {
		t.Fatalf("Inspect sanitized rknetdTar failed: err=%v after=%+v", err, after2)
	}
	if after2.HasStaticIP || after2.HasStaticDNS || after2.NetworkMethod != "dhcp" || after2.MD5 != outMD52 {
		t.Fatalf("expected dhcp IP & DNS after sanitize, got %+v", after2)
	}
}
