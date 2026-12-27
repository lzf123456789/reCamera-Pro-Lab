package client

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestFullDeviceFlowWithResume(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	decryptB64 := func(b64 string) (string, error) {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return "", err
		}
		plain, err := rsa.DecryptPKCS1v15(rand.Reader, priv, raw)
		return string(plain), err
	}

	var mu sync.Mutex
	adminPwd := FactoryDefaultPassword
	var uploaded bytes.Buffer
	failSecondChunkOnce := true
	recoveryTriggered := false

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/cgi-bin/entry.cgi/system/key":
			_ = json.NewEncoder(w).Encode(map[string]string{"sPublicKey": pubPEM})

		case r.Method == http.MethodPut && r.URL.Path == "/cgi-bin/entry.cgi/system/password":
			if r.Header.Get("X-First-Passwd") != "reCamera" {
				http.Error(w, "missing first passwd header", http.StatusUnauthorized)
				return
			}
			var body struct {
				User   string `json:"sUserName"`
				OldEnc string `json:"sOldPassword"`
				NewEnc string `json:"sNewPassword"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			oldP, _ := decryptB64(body.OldEnc)
			newP, _ := decryptB64(body.NewEnc)
			if oldP != adminPwd {
				http.Error(w, "wrong old password", http.StatusBadRequest)
				return
			}
			adminPwd = newP
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0})

		case r.Method == http.MethodPost && r.URL.Path == "/cgi-bin/entry.cgi/system/login":
			var body struct {
				User string `json:"sUserName"`
				Pwd  string `json:"sPassword"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			plain, err := decryptB64(body.Pwd)
			if err != nil || body.User != "admin" || plain != adminPwd {
				_ = json.NewEncoder(w).Encode(map[string]any{"iStatus": -1, "iAuth": 0})
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "token", Value: "mock-jwt-token", Path: "/"})
			_ = json.NewEncoder(w).Encode(map[string]any{"iStatus": 0, "iAuth": 1})

		case r.Method == http.MethodPost && r.URL.Path == "/cgi-bin/entry.cgi/system/firmware-upgrade":
			c, err := r.Cookie("token")
			if err != nil || c.Value != "mock-jwt-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			q := r.URL.Query()
			if q.Get("upload-type") == "resumable" {
				uploaded.Reset()
				_ = json.NewEncoder(w).Encode(map[string]string{"id": "sess-1"})
				return
			}
			if q.Get("id") == "sess-1" {
				if !strings.Contains(r.Header.Get("Content-Type"), "text/plain") {
					// Mimic real nginx+entry.cgi: HTTP 200 OK with JSON code=400!
					_ = json.NewEncoder(w).Encode(map[string]any{"code": 400, "message": "Error parsing request!"})
					return
				}
				chunk, _ := io.ReadAll(r.Body)
				if len(chunk) == 0 {
					last := uploaded.Len() - 1
					if last < 0 {
						last = 0
					}
					w.WriteHeader(308)
					_ = json.NewEncoder(w).Encode(map[string]string{"range": fmt.Sprintf("bytes 0-%d", last)})
					return
				}
				// Simulate one transient network failure on the 2nd chunk
				if uploaded.Len() > 0 && failSecondChunkOnce {
					failSecondChunkOnce = false
					http.Error(w, "simulated transient error", http.StatusInternalServerError)
					return
				}
				uploaded.Write(chunk)
				w.WriteHeader(308)
				_ = json.NewEncoder(w).Encode(map[string]string{"range": fmt.Sprintf("bytes 0-%d", uploaded.Len()-1)})
				return
			}
			if q.Get("start") == "sess-1" {
				sum := md5.Sum(uploaded.Bytes())
				actual := hex.EncodeToString(sum[:])
				if !strings.EqualFold(actual, q.Get("md5sum")) {
					http.Error(w, "md5 mismatch", http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "success"})
				return
			}

		case r.Method == http.MethodPost && r.URL.Path == "/cgi-bin/entry.cgi/system/recovery":
			recoveryTriggered = true
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "success"})

		case r.Method == http.MethodGet && r.URL.Path == "/cgi-bin/entry.cgi/system/update-status":
			_ = json.NewEncoder(w).Encode(map[string]string{"sStatus": "success", "sCurrentVersion": "V1.3.2"})

		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())

	// Use 16KB chunks to exercise multiple chunks + simulated transient error + resume
	cli, err := New("127.0.0.1", u.Hostname(), port, false, 16*1024)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 1. Activate initial password
	if err := cli.ActivateFirstPassword(ctx, "Admin@1234"); err != nil {
		t.Fatalf("ActivateFirstPassword failed: %v", err)
	}
	// 2. Login with newly activated password
	if err := cli.Login(ctx, "admin", "Admin@1234"); err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	// 3. Resumable upload across 4 chunks with transient failure recovery
	payload := make([]byte, 55*1024)
	_, _ = rand.Read(payload)
	sum := md5.Sum(payload)
	expectedMD5 := hex.EncodeToString(sum[:])

	fwFile := filepath.Join(t.TempDir(), "update_ota.tar")
	if err := os.WriteFile(fwFile, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	var lastSent int64
	if err := cli.UploadResumable(ctx, fwFile, expectedMD5, func(sent, total int64) {
		lastSent = sent
	}); err != nil {
		t.Fatalf("UploadResumable failed: %v", err)
	}
	if lastSent != int64(len(payload)) {
		t.Fatalf("expected %d sent, got %d", len(payload), lastSent)
	}
	// 4. Trigger recovery & verify update-status
	if err := cli.TriggerRecovery(ctx); err != nil {
		t.Fatalf("TriggerRecovery failed: %v", err)
	}
	if !recoveryTriggered {
		t.Fatalf("expected recovery endpoint to be invoked")
	}
	st, err := cli.GetUpdateStatus(ctx)
	if err != nil || st.Status != "success" || st.CurrentVersion != "V1.3.2" {
		t.Fatalf("unexpected update-status: %+v err=%v", st, err)
	}
}

func TestConfigExportImportAndReboot(t *testing.T) {
	configBytes := make([]byte, 40*1024)
	_, _ = rand.Read(configBytes)
	expectedSum := md5.Sum(configBytes)
	expectedMD5 := hex.EncodeToString(expectedSum[:])

	var mu sync.Mutex
	var uploaded bytes.Buffer
	rebooted := false
	gotPreserveNetwork := false

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/cgi-bin/entry.cgi/config/export":
			_ = json.NewEncoder(w).Encode(map[string]any{"url": "/download/config.tar", "size": len(configBytes)})
		case r.Method == http.MethodGet && r.URL.Path == "/download/config.tar":
			_, _ = w.Write(configBytes)
		case r.Method == http.MethodPost && r.URL.Path == "/cgi-bin/entry.cgi/config/upload":
			q := r.URL.Query()
			if q.Get("upload-type") == "resumable" {
				uploaded.Reset()
				_ = json.NewEncoder(w).Encode(map[string]string{"id": "0123456789abcdef0123456789abcdef"})
				return
			}
			if q.Get("id") != "" {
				if !strings.Contains(r.Header.Get("Content-Type"), "text/plain") {
					_ = json.NewEncoder(w).Encode(map[string]any{"code": 400, "message": "bad content type"})
					return
				}
				chunk, _ := io.ReadAll(r.Body)
				uploaded.Write(chunk)
				w.WriteHeader(308)
				_ = json.NewEncoder(w).Encode(map[string]string{"range": fmt.Sprintf("bytes 0-%d", uploaded.Len()-1)})
				return
			}
			if q.Get("start") != "" {
				sum := md5.Sum(uploaded.Bytes())
				if !strings.EqualFold(hex.EncodeToString(sum[:]), q.Get("md5sum")) {
					_ = json.NewEncoder(w).Encode(map[string]any{"code": 400, "message": "MD5 mismatch"})
					return
				}
				if q.Get("preserve_network") == "1" {
					gotPreserveNetwork = true
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "success to import config", "preserve_network": gotPreserveNetwork})
				return
			}
		case r.Method == http.MethodPost && r.URL.Path == "/cgi-bin/entry.cgi/system/reboot":
			rebooted = true
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "success"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())
	cli, err := New("127.0.0.1", u.Hostname(), port, false, 16*1024)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	outPath := filepath.Join(t.TempDir(), "config.tar")
	n, err := cli.ExportConfig(ctx, outPath, nil)
	if err != nil || n != int64(len(configBytes)) {
		t.Fatalf("ExportConfig failed: n=%d err=%v", n, err)
	}
	if err := cli.UploadConfig(ctx, outPath, expectedMD5, true, nil); err != nil {
		t.Fatalf("UploadConfig failed: %v", err)
	}
	if !gotPreserveNetwork {
		t.Fatalf("expected preserve_network=1 query param on config upload commit")
	}
	if err := cli.TriggerReboot(ctx); err != nil || !rebooted {
		t.Fatalf("TriggerReboot failed: rebooted=%v err=%v", rebooted, err)
	}
}

func TestChangePasswordAndPolicy(t *testing.T) {
	if err := ValidatePasswordPolicy("12345"); err == nil {
		t.Fatalf("expected error for short password")
	}
	if err := ValidatePasswordPolicy("abcdef12"); err == nil {
		t.Fatalf("expected error for only 2 char classes")
	}
	if err := ValidatePasswordPolicy("Abc@123"); err != nil {
		t.Fatalf("unexpected error for strong password: %v", err)
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	decryptB64 := func(b64 string) (string, error) {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return "", err
		}
		plain, err := rsa.DecryptPKCS1v15(rand.Reader, priv, raw)
		return string(plain), err
	}

	curPwd := "Old@1234"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/cgi-bin/entry.cgi/system/key":
			_ = json.NewEncoder(w).Encode(map[string]string{"sPublicKey": pubPEM})
		case r.Method == http.MethodPost && r.URL.Path == "/cgi-bin/entry.cgi/system/login":
			var body struct {
				User string `json:"sUserName"`
				Pwd  string `json:"sPassword"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			plain, _ := decryptB64(body.Pwd)
			if body.User != "admin" || plain != curPwd {
				_ = json.NewEncoder(w).Encode(map[string]any{"iStatus": -1})
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "token", Value: "jwt-ok", Path: "/"})
			_ = json.NewEncoder(w).Encode(map[string]any{"iStatus": 0, "iAuth": 1})
		case r.Method == http.MethodPut && r.URL.Path == "/cgi-bin/entry.cgi/system/password":
			if r.Header.Get("X-First-Passwd") != "" {
				http.Error(w, "unexpected X-First-Passwd on logged-in modify", http.StatusBadRequest)
				return
			}
			c, err := r.Cookie("token")
			if err != nil || c.Value != "jwt-ok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			var body struct {
				User   string `json:"sUserName"`
				OldEnc string `json:"sOldPassword"`
				NewEnc string `json:"sNewPassword"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			oldP, _ := decryptB64(body.OldEnc)
			newP, _ := decryptB64(body.NewEnc)
			if oldP != curPwd {
				_ = json.NewEncoder(w).Encode(map[string]any{"code": -1, "message": "old password wrong"})
				return
			}
			curPwd = newP
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "success to set new passwd"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())
	cli, err := New("127.0.0.1", u.Hostname(), port, false, 16*1024)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := cli.Login(ctx, "admin", "Old@1234"); err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	if err := cli.ChangePassword(ctx, "admin", "Old@1234", "New@5678"); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}
	if curPwd != "New@5678" {
		t.Fatalf("expected password updated to New@5678, got %s", curPwd)
	}
}

func TestSetLanNetworkStaticAndDHCP(t *testing.T) {
	var mu sync.Mutex
	var gotStaticPayload map[string]any
	var gotDHCPPayload map[string]any

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != "/cgi-bin/entry.cgi/network/lan" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"dIpv4": map[string]any{
					"sV4Method":  "static",
					"sV4Address": "192.168.8.141",
					"sV4Netmask": "255.255.255.0",
					"sV4Gateway": "192.168.8.1",
				},
				"dLink": map[string]any{
					"bEnableMethod": true,
					"sDNS1":         "192.168.8.1",
					"sDNS2":         "114.114.114.114",
				},
			})
			return
		}
		if r.Method == http.MethodPut {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			ipv4, _ := body["dIpv4"].(map[string]any)
			if ipv4["sV4Method"] == "static" {
				gotStaticPayload = body
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "Success To Set Ip"})
			} else {
				gotDHCPPayload = body
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "Success To Set Ip", "sExpectedIp": "192.168.8.222"})
			}
		}
	}))
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())
	cli, err := New("127.0.0.1", u.Hostname(), port, false, 16*1024)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	cur, err := cli.GetLanNetwork(ctx)
	if err != nil || cur.Method != "static" || cur.Address != "192.168.8.141" {
		t.Fatalf("unexpected GetLanNetwork: %+v err=%v", cur, err)
	}

	// Static with empty DNS must auto-fill DNS1=Gateway & bEnableMethod=true
	if _, err := cli.SetLanNetwork(ctx, LanNetworkConfig{
		Method:  "static",
		Address: "192.168.8.150",
		Netmask: "255.255.255.0",
		Gateway: "192.168.8.1",
	}); err != nil {
		t.Fatalf("SetLanNetwork static failed: %v", err)
	}
	link, _ := gotStaticPayload["dLink"].(map[string]any)
	if link["bEnableMethod"] != true || link["sDNS1"] != "192.168.8.1" {
		t.Fatalf("expected auto DNS1=gateway for static IP, got: %+v", gotStaticPayload)
	}

	res, err := cli.SetLanNetwork(ctx, LanNetworkConfig{Method: "dhcp"})
	if err != nil || res.ExpectedIP != "192.168.8.222" {
		t.Fatalf("SetLanNetwork dhcp failed: res=%+v err=%v", res, err)
	}
	linkDHCP, _ := gotDHCPPayload["dLink"].(map[string]any)
	if linkDHCP["bEnableMethod"] != false {
		t.Fatalf("expected DHCP DNS mode false, got: %+v", gotDHCPPayload)
	}
}

func TestSetDeviceNameAndOSD(t *testing.T) {
	if _, err := ValidateDeviceName("   "); err == nil {
		t.Fatalf("expected error for blank device name")
	}
	if _, err := ValidateDeviceName("bad\nname"); err == nil {
		t.Fatalf("expected error for control char in device name")
	}

	var mu sync.Mutex
	curName := "reCamera Pro"
	curOSD := "reCamera Pro"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/cgi-bin/entry.cgi/system/device-name":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "sDeviceName": curName})
		case r.Method == http.MethodPut && r.URL.Path == "/cgi-bin/entry.cgi/system/device-name":
			var body struct {
				Name string `json:"sDeviceName"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			curName = body.Name
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "success", "sDeviceName": curName})
		case r.Method == http.MethodGet && r.URL.Path == "/cgi-bin/entry.cgi/osd/cfg":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"attribute":          map[string]any{"iFontSize": 32},
				"channelNameOverlay": map[string]any{"iEnabled": 1, "iPositionX": 0.05, "iPositionY": 0.05, "sChannelName": curOSD},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/cgi-bin/entry.cgi/osd/cfg":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			ch, _ := body["channelNameOverlay"].(map[string]any)
			curOSD, _ = ch["sChannelName"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "success"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())
	cli, err := New("127.0.0.1", u.Hostname(), port, false, 16*1024)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	got, err := cli.GetDeviceName(ctx)
	if err != nil || got != "reCamera Pro" {
		t.Fatalf("unexpected default device name: %q err=%v", got, err)
	}
	if _, err := cli.SetDeviceName(ctx, "东门入口-01"); err != nil {
		t.Fatalf("SetDeviceName failed: %v", err)
	}
	if curName != "东门入口-01" {
		t.Fatalf("expected curName updated, got %q", curName)
	}
	if err := cli.SetOSDChannelName(ctx, "东门入口-01"); err != nil {
		t.Fatalf("SetOSDChannelName failed: %v", err)
	}
	if curOSD != "东门入口-01" {
		t.Fatalf("expected curOSD updated, got %q", curOSD)
	}
}
