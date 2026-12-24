package firmware

import (
	"archive/tar"
	"os"
	"path/filepath"
	"testing"
)

func createTestTar(t *testing.T, path string, files map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tw := tar.NewWriter(f)
	for name, content := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestInspectValidAndInvalid(t *testing.T) {
	dir := t.TempDir()

	validPath := filepath.Join(dir, "update_ota.tar")
	createTestTar(t, validPath, map[string][]byte{
		"boot.img":         []byte("fake-boot"),
		"rootfs.img":       []byte("fake-rootfs-payload"),
		"RK_OTA_update.sh": []byte("#!/bin/sh\necho ok\n"),
	})

	pkg, err := Inspect(validPath, "V1.3.2")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !pkg.Valid {
		t.Fatalf("expected valid package, got error: %s", pkg.ValidationError)
	}
	if len(pkg.MD5) != 32 {
		t.Fatalf("expected 32-char md5, got %q", pkg.MD5)
	}
	if pkg.TargetVersion != "V1.3.2" {
		t.Fatalf("unexpected target version: %q", pkg.TargetVersion)
	}

	// Missing rootfs.img must be rejected
	badPath := filepath.Join(dir, "bad.tar")
	createTestTar(t, badPath, map[string][]byte{
		"boot.img":         []byte("fake-boot"),
		"RK_OTA_update.sh": []byte("#!/bin/sh\n"),
	})
	badPkg, err := Inspect(badPath, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if badPkg.Valid {
		t.Fatalf("expected invalid package when rootfs.img is missing")
	}
}

func TestInspectWithProgress(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "update_ota.tar")
	payload := make([]byte, 1024*1024)
	createTestTar(t, p, map[string][]byte{
		"boot.img":         []byte("boot"),
		"rootfs.img":       payload,
		"RK_OTA_update.sh": []byte("#!/bin/sh\n"),
	})

	var calls int
	var lastDone, lastTotal int64
	pkg, err := InspectWithProgress(p, "V1.3.8", func(done, total int64) {
		if done < lastDone {
			t.Fatalf("progress went backwards: %d < %d", done, lastDone)
		}
		lastDone = done
		lastTotal = total
		calls++
	})
	if err != nil || !pkg.Valid {
		t.Fatalf("InspectWithProgress failed: err=%v pkg=%+v", err, pkg)
	}
	if calls < 2 || lastTotal <= 0 || lastDone != lastTotal {
		t.Fatalf("unexpected progress trace: calls=%d done=%d total=%d", calls, lastDone, lastTotal)
	}
}
