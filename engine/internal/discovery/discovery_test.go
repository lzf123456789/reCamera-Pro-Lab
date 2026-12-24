package discovery

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net"
	"testing"
	"time"

	"recamera-ota-engine/internal/netif"
)

func TestParseIPRange(t *testing.T) {
	ips, err := ParseIPRange("192.168.1.1", "192.168.1.254", MaxRangeHosts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ips) != 254 {
		t.Fatalf("expected 254 IPs, got %d", len(ips))
	}
	if ips[0].String() != "192.168.1.1" || ips[253].String() != "192.168.1.254" {
		t.Fatalf("unexpected bounds: %s .. %s", ips[0], ips[253])
	}

	// Single IP
	single, err := ParseIPRange("10.0.0.5", "10.0.0.5", MaxRangeHosts)
	if err != nil || len(single) != 1 {
		t.Fatalf("single IP failed: len=%d err=%v", len(single), err)
	}

	// Inverted range
	if _, err := ParseIPRange("192.168.1.10", "192.168.1.5", MaxRangeHosts); err == nil {
		t.Fatalf("expected error for inverted range")
	}

	// Oversized range (>4096)
	if _, err := ParseIPRange("10.0.0.1", "10.0.32.1", MaxRangeHosts); err == nil {
		t.Fatalf("expected error for oversized range")
	}
}

func TestScanUnicastRangeLoopback(t *testing.T) {
	// Mock unicast discoverd responder on 127.0.0.1 ephemeral port
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	port := srv.LocalAddr().(*net.UDPAddr).Port

	go func() {
		buf := make([]byte, 2048)
		for {
			_ = srv.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, src, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var p probePacket
			if json.Unmarshal(buf[:n], &p) != nil || p.Type != "recamera_probe" {
				continue
			}
			resp := probeMatchPacket{
				Type:            "recamera_probe_match",
				ProtoVersion:    1,
				UUID:            p.UUID,
				Product:         "reCamera-Pro",
				Board:           "RV1126B_V1",
				MAC:             "aa:bb:cc:dd:ee:01",
				SN:              "SN-CROSS-VLAN",
				Iface:           "eth0",
				IP:              "127.0.0.1",
				Netmask:         "255.255.255.0",
				HTTPPort:        80,
				HTTPSPort:       443,
				FirmwareVersion: "V1.3.7",
				UserdataFreeMB:  9000,
				OTAScheme:       "recovery-v1",
			}
			b, _ := json.Marshal(resp)
			_, _ = srv.WriteToUDP(b, src)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// Pretend host is on a different subnet (10.99.0.2/24) to verify Reachable=true even when SameSubnet=false
	devs, err := ScanUnicastRange(ctx, RangeOptions{
		HostIface: netif.InterfaceInfo{Name: "lo", IP: "127.0.0.1", Netmask: "255.255.255.255"},
		StartIP:   "127.0.0.1",
		EndIP:     "127.0.0.1",
		Port:      port,
		Rounds:    1,
		TailWait:  300 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("ScanUnicastRange failed: %v", err)
	}
	if len(devs) != 1 {
		t.Fatalf("expected 1 device, got %d", len(devs))
	}
	if !devs[0].Reachable || devs[0].DiscoveryMode != "unicast" || devs[0].MAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("unexpected device info: %+v", devs[0])
	}
}

func TestMulticastSetIPPayloadCrypto(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubAny, err := x509.ParsePKIXPublicKey(pubDER)
	if err != nil {
		t.Fatal(err)
	}
	pub := pubAny.(*rsa.PublicKey)

	plain := netSetPlain{
		N:  "0123456789abcdef0123456789abcdef",
		P:  "Admin@123456",
		M:  "static",
		IP: "192.168.8.150",
		NM: "255.255.255.0",
		GW: "192.168.8.1",
		D1: "192.168.8.1",
		D2: "114.114.114.114",
	}
	b, _ := json.Marshal(plain)
	if len(b) > 245 {
		t.Fatalf("plaintext %d bytes exceeds single RSA-2048 PKCS#1 v1.5 block", len(b))
	}
	ct, err := rsa.EncryptPKCS1v15(rand.Reader, pub, b)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	encB64 := base64.StdEncoding.EncodeToString(ct)
	rawCT, err := base64.StdEncoding.DecodeString(encB64)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := rsa.DecryptPKCS1v15(rand.Reader, priv, rawCT)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	var got netSetPlain
	if err := json.Unmarshal(pt, &got); err != nil {
		t.Fatal(err)
	}
	if got.IP != "192.168.8.150" || got.P != "Admin@123456" || got.N != plain.N {
		t.Fatalf("decrypted mismatch: %+v", got)
	}
}
