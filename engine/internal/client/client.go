package client

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultChunkSize matches Nginx default 1MiB body limit on /cgi-bin/
	// and the existing Web UI LocalFirmwareUpdateContext.js chunk size (512KiB).
	DefaultChunkSize       = 512 * 1024
	FactoryDefaultPassword = "recamera"
)

// Client speaks the reCamera Pro HTTP/HTTPS CGI REST API and optional fast stream endpoint.
type Client struct {
	originURL    string
	baseURL      string
	httpClient   *http.Client
	streamClient *http.Client
	chunkSize    int64
}

// StreamUploadResult summarizes a completed fast streaming upload.
type StreamUploadResult struct {
	RawBytes  int64 `json:"rawBytes"`
	WireBytes int64 `json:"wireBytes"`
	ElapsedMs int64 `json:"elapsedMs"`
}

// New creates a device API client bound to the chosen local hostIP so traffic
// always exits via the selected network interface.
func New(hostIP string, devIP string, port int, useHTTPS bool, chunkSize int64) (*Client, error) {
	scheme := "http"
	if useHTTPS {
		scheme = "https"
	}
	if port <= 0 {
		if useHTTPS {
			port = 443
		} else {
			port = 80
		}
	}
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if ip := net.ParseIP(hostIP); ip != nil && !ip.IsUnspecified() {
		dialer.LocalAddr = &net.TCPAddr{IP: ip}
	}

	transport := &http.Transport{
		DialContext:         dialer.DialContext,
		MaxIdleConns:        4,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 8 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // devices use self-signed LAN certs
		},
	}

	origin := fmt.Sprintf("%s://%s:%d", scheme, devIP, port)
	return &Client{
		originURL: origin,
		baseURL:   origin + "/cgi-bin/entry.cgi",
		httpClient: &http.Client{
			Transport: transport,
			Jar:       jar,
			Timeout:   90 * time.Second,
		},
		streamClient: &http.Client{
			Transport: transport,
			Jar:       jar,
			Timeout:   15 * time.Minute,
		},
		chunkSize: chunkSize,
	}, nil
}

// GetPublicKey fetches the device's RSA public key PEM.
func (c *Client) GetPublicKey(ctx context.Context) (*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/system/key", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if err := checkAPIError(resp.StatusCode, body); err != nil {
		return nil, fmt.Errorf("GET /system/key: %w", err)
	}
	var res struct {
		PublicKey string `json:"sPublicKey"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, fmt.Errorf("parse public key response: %w", err)
	}
	if res.PublicKey == "" {
		return nil, fmt.Errorf("empty sPublicKey")
	}
	return parseRSAPublicKey(res.PublicKey)
}

func parseRSAPublicKey(pemStr string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("invalid PEM public key")
	}
	if pubAny, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		if rsaPub, ok := pubAny.(*rsa.PublicKey); ok {
			return rsaPub, nil
		}
	}
	if rsaPub, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return rsaPub, nil
	}
	return nil, fmt.Errorf("unsupported RSA public key format")
}

func encryptPassword(pub *rsa.PublicKey, plain string) (string, error) {
	cipher, err := rsa.EncryptPKCS1v15(rand.Reader, pub, []byte(plain))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(cipher), nil
}

// ValidatePasswordPolicy matches recamera_web_backend's ValidatePasswordInput:
// non-empty, no control/NUL chars, length >= 6, at least 3 of (upper, lower, digit, special).
func ValidatePasswordPolicy(pwd string) error {
	if len(pwd) < 6 {
		return fmt.Errorf("新密码长度不能少于 6 位")
	}
	var hasUpper, hasLower, hasDigit, hasSpecial bool
	for i := 0; i < len(pwd); i++ {
		c := pwd[i]
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("新密码不能包含控制字符")
		}
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		default:
			hasSpecial = true
		}
	}
	classes := 0
	if hasUpper {
		classes++
	}
	if hasLower {
		classes++
	}
	if hasDigit {
		classes++
	}
	if hasSpecial {
		classes++
	}
	if classes < 3 {
		return fmt.Errorf("新密码需包含大写字母、小写字母、数字、特殊字符中的至少 3 类")
	}
	return nil
}

// ChangePassword updates the system admin password on an already-activated device.
// Caller should have authenticated via Login() first so the JWT cookie is attached.
func (c *Client) ChangePassword(ctx context.Context, username, oldPassword, newPassword string) error {
	if err := ValidatePasswordPolicy(newPassword); err != nil {
		return err
	}
	if strings.TrimSpace(username) == "" {
		username = "admin"
	}
	pub, err := c.GetPublicKey(ctx)
	if err != nil {
		return fmt.Errorf("获取公钥失败: %w", err)
	}
	oldEnc, err := encryptPassword(pub, oldPassword)
	if err != nil {
		return fmt.Errorf("原密码加密失败: %w", err)
	}
	newEnc, err := encryptPassword(pub, newPassword)
	if err != nil {
		return fmt.Errorf("新密码加密失败: %w", err)
	}
	payload, _ := json.Marshal(map[string]string{
		"sUserName":    username,
		"sOldPassword": oldEnc,
		"sNewPassword": newEnc,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.baseURL+"/system/password", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("修改密码请求失败: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if err := checkAPIError(resp.StatusCode, body); err != nil {
		return fmt.Errorf("修改密码失败: %w", err)
	}
	return nil
}

// LanNetworkConfig represents wired eth0 IPv4 and DNS settings for /network/lan.
type LanNetworkConfig struct {
	Method  string `json:"method"` // "static" | "dhcp"
	Address string `json:"address"`
	Netmask string `json:"netmask"`
	Gateway string `json:"gateway"`
	DNSMode bool   `json:"dnsManual"` // true = static DNS, false = DHCP DNS
	DNS1    string `json:"dns1"`
	DNS2    string `json:"dns2"`
}

// SetLanNetworkResult captures optional fields returned by PUT /network/lan.
type SetLanNetworkResult struct {
	ExpectedIP     string
	ConnectionDrop bool // true when board switched IP before closing HTTP response
}

// GetLanNetwork queries GET /cgi-bin/entry.cgi/network/lan for eth0's active config.
func (c *Client) GetLanNetwork(ctx context.Context) (*LanNetworkConfig, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/network/lan", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("获取设备网络配置失败: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if err := checkAPIError(resp.StatusCode, body); err != nil {
		return nil, err
	}
	var raw struct {
		DIpv4 struct {
			Method  string `json:"sV4Method"`
			Address string `json:"sV4Address"`
			Netmask string `json:"sV4Netmask"`
			Gateway string `json:"sV4Gateway"`
		} `json:"dIpv4"`
		DLink struct {
			EnableMethod bool   `json:"bEnableMethod"`
			DNS1         string `json:"sDNS1"`
			DNS2         string `json:"sDNS2"`
		} `json:"dLink"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("解析设备网络配置失败: %w", err)
	}
	return &LanNetworkConfig{
		Method:  strings.ToLower(strings.TrimSpace(raw.DIpv4.Method)),
		Address: strings.TrimSpace(raw.DIpv4.Address),
		Netmask: strings.TrimSpace(raw.DIpv4.Netmask),
		Gateway: strings.TrimSpace(raw.DIpv4.Gateway),
		DNSMode: raw.DLink.EnableMethod,
		DNS1:    strings.TrimSpace(raw.DLink.DNS1),
		DNS2:    strings.TrimSpace(raw.DLink.DNS2),
	}, nil
}

// SetLanNetwork invokes PUT /cgi-bin/entry.cgi/network/lan to change eth0 IPv4/DNS config.
// Because switching the device's IP can immediately break the existing TCP socket before
// nginx flushes the HTTP response, connection reset/EOF/timeout after write is reported
// via ConnectionDrop=true so the caller can verify the new IP.
func (c *Client) SetLanNetwork(ctx context.Context, cfg LanNetworkConfig) (*SetLanNetworkResult, error) {
	method := strings.ToLower(strings.TrimSpace(cfg.Method))
	if method != "static" && method != "dhcp" {
		return nil, fmt.Errorf("无效网络模式: %q（仅支持 static 或 dhcp）", cfg.Method)
	}

	ipv4 := map[string]any{
		"sV4Method": method,
	}
	link := map[string]any{}

	if method == "static" {
		if net.ParseIP(cfg.Address).To4() == nil {
			return nil, fmt.Errorf("目标静态 IP 格式无效: %q", cfg.Address)
		}
		if net.ParseIP(cfg.Netmask).To4() == nil {
			return nil, fmt.Errorf("子网掩码格式无效: %q", cfg.Netmask)
		}
		if net.ParseIP(cfg.Gateway).To4() == nil {
			return nil, fmt.Errorf("网关地址格式无效: %q", cfg.Gateway)
		}
		ipv4["sV4Address"] = cfg.Address
		ipv4["sV4Netmask"] = cfg.Netmask
		ipv4["sV4Gateway"] = cfg.Gateway

		// network_api.cpp mandates static DNS with at least one DNS server when IPv4 is static.
		dns1 := strings.TrimSpace(cfg.DNS1)
		dns2 := strings.TrimSpace(cfg.DNS2)
		if dns1 == "" && dns2 == "" {
			dns1 = cfg.Gateway
		}
		link["bEnableMethod"] = true
		link["sDNS1"] = dns1
		link["sDNS2"] = dns2
	} else {
		dns1 := strings.TrimSpace(cfg.DNS1)
		dns2 := strings.TrimSpace(cfg.DNS2)
		if cfg.DNSMode && (dns1 != "" || dns2 != "") {
			link["bEnableMethod"] = true
			link["sDNS1"] = dns1
			link["sDNS2"] = dns2
		} else {
			link["bEnableMethod"] = false
		}
	}

	payload, _ := json.Marshal(map[string]any{
		"dIpv4": ipv4,
		"dLink": link,
	})

	reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPut, c.baseURL+"/network/lan", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		errStr := strings.ToLower(err.Error())
		if strings.Contains(errStr, "connection refused") ||
			strings.Contains(errStr, "no route") ||
			strings.Contains(errStr, "host is unreachable") {
			return nil, fmt.Errorf("下发网络配置失败: %w", err)
		}
		if strings.Contains(errStr, "eof") ||
			strings.Contains(errStr, "reset by peer") ||
			strings.Contains(errStr, "forcibly closed") ||
			strings.Contains(errStr, "broken pipe") ||
			strings.Contains(errStr, "deadline exceeded") ||
			strings.Contains(errStr, "timeout") {
			return &SetLanNetworkResult{ConnectionDrop: true}, nil
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return &SetLanNetworkResult{ConnectionDrop: true}, nil
		}
		return nil, fmt.Errorf("下发网络配置失败: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if err := checkAPIError(resp.StatusCode, body); err != nil {
		return nil, fmt.Errorf("修改设备 IP 失败: %w", err)
	}

	var out struct {
		ExpectedIP string `json:"sExpectedIp"`
	}
	_ = json.Unmarshal(body, &out)
	return &SetLanNetworkResult{
		ExpectedIP: strings.TrimSpace(out.ExpectedIP),
	}, nil
}

// ValidateDeviceName checks the device name rules matching system_api.cpp:
// trimmed UTF-8 string, 1..64 bytes, no ASCII control characters.
func ValidateDeviceName(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("设备名称不能为空")
	}
	if len(trimmed) > 64 {
		return "", fmt.Errorf("设备名称过长（最多 64 字节，当前 %d 字节）", len(trimmed))
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return "", fmt.Errorf("设备名称不能包含不可见控制字符")
		}
	}
	return trimmed, nil
}

// GetDeviceName queries GET /cgi-bin/entry.cgi/system/device-name.
func (c *Client) GetDeviceName(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/system/device-name", nil)
	if err != nil {
		return "", err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("读取设备名称失败: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if err := checkAPIError(resp.StatusCode, body); err != nil {
		return "", err
	}
	var out struct {
		DeviceName string `json:"sDeviceName"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("解析设备名称响应失败: %w", err)
	}
	if strings.TrimSpace(out.DeviceName) == "" {
		return "reCamera Pro", nil
	}
	return strings.TrimSpace(out.DeviceName), nil
}

// SetDeviceName invokes PUT /cgi-bin/entry.cgi/system/device-name to persist the device's custom name.
func (c *Client) SetDeviceName(ctx context.Context, name string) (string, error) {
	trimmed, err := ValidateDeviceName(name)
	if err != nil {
		return "", err
	}
	payload, _ := json.Marshal(map[string]string{
		"sDeviceName": trimmed,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.baseURL+"/system/device-name", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("设置设备名称请求失败: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if err := checkAPIError(resp.StatusCode, body); err != nil {
		return "", fmt.Errorf("设置设备名称失败: %w", err)
	}
	return trimmed, nil
}

// SetOSDChannelName updates channelNameOverlay.sChannelName via GET+PUT /cgi-bin/entry.cgi/osd/cfg.
func (c *Client) SetOSDChannelName(ctx context.Context, name string) error {
	trimmed, err := ValidateDeviceName(name)
	if err != nil {
		return err
	}
	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/osd/cfg", nil)
	if err != nil {
		return err
	}
	getResp, err := c.httpClient.Do(getReq)
	if err != nil {
		return fmt.Errorf("读取 OSD 配置失败: %w", err)
	}
	getBody, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if err := checkAPIError(getResp.StatusCode, getBody); err != nil {
		return fmt.Errorf("读取 OSD 配置失败: %w", err)
	}

	var cfg map[string]any
	if err := json.Unmarshal(getBody, &cfg); err != nil || cfg == nil {
		return fmt.Errorf("解析 OSD 配置失败")
	}
	ch, ok := cfg["channelNameOverlay"].(map[string]any)
	if !ok || ch == nil {
		return fmt.Errorf("OSD 配置缺少 channelNameOverlay 字段")
	}
	ch["sChannelName"] = trimmed

	putBody, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, c.baseURL+"/osd/cfg", bytes.NewReader(putBody))
	if err != nil {
		return err
	}
	putReq.Header.Set("Content-Type", "application/json")
	putResp, err := c.httpClient.Do(putReq)
	if err != nil {
		return fmt.Errorf("写入 OSD 通道名失败: %w", err)
	}
	defer putResp.Body.Close()
	respBody, _ := io.ReadAll(putResp.Body)
	if err := checkAPIError(putResp.StatusCode, respBody); err != nil {
		return fmt.Errorf("更新 OSD 通道名失败: %w", err)
	}
	return nil
}

// ActivateFirstPassword sets the initial admin password on an unactivated (bFirst=true) device.
func (c *Client) ActivateFirstPassword(ctx context.Context, newPassword string) error {
	pub, err := c.GetPublicKey(ctx)
	if err != nil {
		return err
	}
	oldEnc, err := encryptPassword(pub, FactoryDefaultPassword)
	if err != nil {
		return err
	}
	newEnc, err := encryptPassword(pub, newPassword)
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]string{
		"sUserName":    "admin",
		"sOldPassword": oldEnc,
		"sNewPassword": newEnc,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.baseURL+"/system/password", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-First-Passwd", "reCamera")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if err := checkAPIError(resp.StatusCode, body); err != nil {
		return fmt.Errorf("激活密码失败: %w", err)
	}
	return nil
}

// Login authenticates with username/password via RSA PKCS#1 v1.5 and stores the JWT cookie.
func (c *Client) Login(ctx context.Context, username, password string) error {
	if username == "" {
		username = "admin"
	}
	pub, err := c.GetPublicKey(ctx)
	if err != nil {
		return fmt.Errorf("获取公钥失败: %w", err)
	}
	encPwd, err := encryptPassword(pub, password)
	if err != nil {
		return fmt.Errorf("密码加密失败: %w", err)
	}
	payload, _ := json.Marshal(map[string]string{
		"sUserName": username,
		"sPassword": encPwd,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/system/login?expire=day", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("登录请求失败: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if err := checkAPIError(resp.StatusCode, body); err != nil {
		return fmt.Errorf("登录失败: %w", err)
	}

	var res struct {
		Status   int `json:"iStatus"`
		WaitTime int `json:"sWaittime"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return fmt.Errorf("解析登录响应失败: %w", err)
	}
	if res.Status == -3 {
		return fmt.Errorf("登录失败次数过多，设备已锁定 %d 秒", res.WaitTime)
	}
	if res.Status < 0 {
		return fmt.Errorf("用户名或密码错误 (iStatus=%d)", res.Status)
	}
	return nil
}

// SupportsStreamUpload probes whether the device exposes the fast single-stream
// /api/v1/ota/stream-upload endpoint (otarecvd behind nginx auth_request).
func (c *Client) SupportsStreamUpload(ctx context.Context) bool {
	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, c.originURL+"/api/v1/ota/stream-upload", nil)
	if err != nil {
		return false
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return false
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var res struct {
		Code    int  `json:"code"`
		Capable bool `json:"capable"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return false
	}
	return res.Code == 0 && res.Capable
}

// UploadStreamGzip streams filePath with real-time gzip -1 compression over a single
// HTTP connection to /api/v1/ota/stream-upload, where otarecvd simultaneously inflates,
// verifies MD5 + tar entries in RAM, and writes 1 MiB blocks to /userdata/update_ota.tar.
func (c *Client) UploadStreamGzip(ctx context.Context, filePath string, expectedMD5 string, onProgress func(sent, total int64)) (*StreamUploadResult, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	totalSize := st.Size()

	pr, pw := io.Pipe()
	go func() {
		defer f.Close()
		gz, err := gzip.NewWriterLevel(pw, gzip.BestSpeed)
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		buf := make([]byte, 256*1024)
		var sentRaw int64
		for {
			if ctx.Err() != nil {
				_ = gz.Close()
				_ = pw.CloseWithError(ctx.Err())
				return
			}
			n, rerr := f.Read(buf)
			if n > 0 {
				if _, werr := gz.Write(buf[:n]); werr != nil {
					_ = gz.Close()
					_ = pw.CloseWithError(werr)
					return
				}
				sentRaw += int64(n)
				if onProgress != nil {
					// Cap at totalSize-1 until device finishes fsync + MD5 verification
					reported := sentRaw
					if reported >= totalSize && totalSize > 1 {
						reported = totalSize - 1
					}
					onProgress(reported, totalSize)
				}
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				_ = gz.Close()
				_ = pw.CloseWithError(rerr)
				return
			}
		}
		if err := gz.Close(); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		_ = pw.Close()
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.originURL+"/api/v1/ota/stream-upload", pr)
	if err != nil {
		_ = pr.Close()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-OTA-MD5", strings.ToLower(expectedMD5))
	req.Header.Set("X-OTA-Raw-Size", strconv.FormatInt(totalSize, 10))
	req.Header.Set("X-OTA-Encoding", "gzip")

	resp, err := c.streamClient.Do(req)
	if err != nil {
		_ = pr.Close()
		return nil, fmt.Errorf("流式上传请求失败: %w", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if err := checkAPIError(resp.StatusCode, body); err != nil {
		return nil, fmt.Errorf("流式上传校验失败: %w", err)
	}

	var result StreamUploadResult
	_ = json.Unmarshal(body, &result)
	if onProgress != nil {
		onProgress(totalSize, totalSize)
	}
	return &result, nil
}

// UploadResumable streams filePath in chunks to /system/firmware-upgrade with automatic
// offset-based resume on transient errors, then verifies MD5 & tar integrity via start.
func (c *Client) UploadResumable(ctx context.Context, filePath string, expectedMD5 string, onProgress func(sent, total int64)) error {
	return c.uploadResumableEndpoint(ctx, "/system/firmware-upgrade", filePath, expectedMD5, "", "固件", onProgress)
}

// UploadConfig streams config.tar to /config/upload using the exact resumable protocol
// in config_api.cpp, then commits atomically via ImportConfigArchiveAtomically.
// When preserveNetwork is true, appends &preserve_network=1 on commit so the device
// atomically preserves its own rknetd.ini, eth0_dns_mode, Wi-Fi profiles, and [network.*].
func (c *Client) UploadConfig(ctx context.Context, filePath string, expectedMD5 string, preserveNetwork bool, onProgress func(sent, total int64)) error {
	extraQuery := ""
	if preserveNetwork {
		extraQuery = "&preserve_network=1"
	}
	return c.uploadResumableEndpoint(ctx, "/config/upload", filePath, expectedMD5, extraQuery, "配置", onProgress)
}

func (c *Client) uploadResumableEndpoint(ctx context.Context, endpointPath, filePath, expectedMD5, startExtraQuery, kindLabel string, onProgress func(sent, total int64)) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return err
	}
	totalSize := st.Size()

	// 1. Initialize upload session (must use Content-Type: text/plain per rest_api.cpp)
	initURL := c.baseURL + endpointPath + "?upload-type=resumable"
	initReq, err := http.NewRequestWithContext(ctx, http.MethodPost, initURL, nil)
	if err != nil {
		return err
	}
	initReq.Header.Set("Content-Type", "text/plain")
	initReq.Header.Set("File-Size", strconv.FormatInt(totalSize, 10))
	initResp, err := c.httpClient.Do(initReq)
	if err != nil {
		return fmt.Errorf("初始化%s上传会话失败: %w", kindLabel, err)
	}
	initBody, _ := io.ReadAll(initResp.Body)
	initResp.Body.Close()
	if err := checkAPIError(initResp.StatusCode, initBody); err != nil {
		return fmt.Errorf("初始化%s上传被拒绝: %w", kindLabel, err)
	}

	var initRes struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(initBody, &initRes); err != nil || initRes.ID == "" {
		if hdrID := initResp.Header.Get("File-Id"); hdrID != "" {
			initRes.ID = hdrID
		} else {
			return fmt.Errorf("无效上传会话响应: %s", strings.TrimSpace(string(initBody)))
		}
	}
	sessionID := initRes.ID

	// 2. Stream chunks with resume-on-error
	buf := make([]byte, c.chunkSize)
	var offset int64
	const maxChunkRetries = 4
	consecutiveFailures := 0

	for offset < totalSize {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return err
		}
		toRead := c.chunkSize
		if remaining := totalSize - offset; remaining < toRead {
			toRead = remaining
		}
		n, err := io.ReadFull(f, buf[:toRead])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		chunk := buf[:n]

		chunkURL := c.baseURL + endpointPath + "?id=" + url.QueryEscape(sessionID)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, chunkURL, bytes.NewReader(chunk))
		if err != nil {
			return err
		}
		// Critical: entry.cgi parseRequest() only accepts text/plain for raw binary chunks
		// and rejects application/octet-stream with {"code":400,"message":"Error parsing request!"}
		req.Header.Set("Content-Type", "text/plain")
		req.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d", offset, offset+int64(len(chunk))-1))
		req.ContentLength = int64(len(chunk))

		resp, err := c.httpClient.Do(req)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if apiErr := checkAPIError(resp.StatusCode, body); apiErr != nil {
				err = fmt.Errorf("分片上传失败: %w", apiErr)
			} else if resp.StatusCode == http.StatusPermanentRedirect || resp.StatusCode == 308 || resp.StatusCode == http.StatusOK {
				if serverOff, ok := parseRangeEnd(body); ok && serverOff > offset {
					offset = serverOff
					consecutiveFailures = 0
					if onProgress != nil {
						onProgress(offset, totalSize)
					}
					continue
				}
				err = fmt.Errorf("设备未确认写入进度: %s", strings.TrimSpace(string(body)))
			} else {
				err = fmt.Errorf("分片上传 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
			}
		}

		consecutiveFailures++
		if consecutiveFailures >= maxChunkRetries {
			return fmt.Errorf("分片续传失败 (offset=%d): %w", offset, err)
		}

		// Backoff, then query device for authoritative committed offset before retrying
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(consecutiveFailures) * 400 * time.Millisecond):
		}
		if srvOff, qErr := c.queryUploadedOffset(ctx, endpointPath, sessionID); qErr == nil {
			offset = srvOff
			if onProgress != nil {
				onProgress(offset, totalSize)
			}
		}
	}

	// 3. Finalize & verify MD5 + tar contents
	startURL := fmt.Sprintf("%s%s?start=%s&md5sum=%s%s",
		c.baseURL, endpointPath, url.QueryEscape(sessionID), url.QueryEscape(strings.ToLower(expectedMD5)), startExtraQuery)
	startReq, err := http.NewRequestWithContext(ctx, http.MethodPost, startURL, nil)
	if err != nil {
		return err
	}
	startReq.Header.Set("Content-Type", "text/plain")
	startResp, err := c.httpClient.Do(startReq)
	if err != nil {
		return fmt.Errorf("校验阶段请求失败: %w", err)
	}
	startBody, _ := io.ReadAll(startResp.Body)
	startResp.Body.Close()
	if err := checkAPIError(startResp.StatusCode, startBody); err != nil {
		return fmt.Errorf("设备校验/应用%s失败: %w", kindLabel, err)
	}
	return nil
}

// ExportConfig invokes GET /config/export and downloads /download/config.tar to dstPath.
func (c *Client) ExportConfig(ctx context.Context, dstPath string, onProgress func(done, total int64)) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/config/export", nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("请求设备导出配置失败: %w", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err := checkAPIError(resp.StatusCode, body); err != nil {
		return 0, fmt.Errorf("设备导出配置失败: %w", err)
	}

	var exportRes struct {
		URL  string `json:"url"`
		Size int64  `json:"size"`
	}
	if err := json.Unmarshal(body, &exportRes); err != nil || exportRes.URL == "" {
		return 0, fmt.Errorf("设备导出响应无效: %s", strings.TrimSpace(string(body)))
	}

	dlURL := exportRes.URL
	if !strings.HasPrefix(dlURL, "http://") && !strings.HasPrefix(dlURL, "https://") {
		if !strings.HasPrefix(dlURL, "/") {
			dlURL = "/" + dlURL
		}
		dlURL = c.originURL + dlURL
	}

	dlReq, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return 0, err
	}
	dlResp, err := c.streamClient.Do(dlReq)
	if err != nil {
		return 0, fmt.Errorf("下载配置包失败: %w", err)
	}
	defer dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(dlResp.Body, 4096))
		return 0, fmt.Errorf("下载配置包 HTTP %d: %s", dlResp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	total := exportRes.Size
	if total <= 0 && dlResp.ContentLength > 0 {
		total = dlResp.ContentLength
	}

	partPath := dstPath + ".part"
	out, err := os.Create(partPath)
	if err != nil {
		return 0, err
	}

	buf := make([]byte, 256*1024)
	var done int64
	if onProgress != nil {
		onProgress(0, total)
	}
	for {
		n, rerr := dlResp.Body.Read(buf)
		if n > 0 {
			if _, werr := out.Write(buf[:n]); werr != nil {
				out.Close()
				_ = os.Remove(partPath)
				return 0, fmt.Errorf("写入本地配置包失败: %w", werr)
			}
			done += int64(n)
			if onProgress != nil {
				onProgress(done, total)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			out.Close()
			_ = os.Remove(partPath)
			return 0, fmt.Errorf("读取配置包数据流失败: %w", rerr)
		}
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(partPath)
		return 0, err
	}
	if done == 0 {
		_ = os.Remove(partPath)
		return 0, fmt.Errorf("下载的配置包为空")
	}
	if err := os.Rename(partPath, dstPath); err != nil {
		_ = os.Remove(partPath)
		return 0, err
	}
	return done, nil
}

// checkAPIError inspects both the HTTP status code and the JSON {"code":...,"message":...}
// body because nginx+fcgiwrap rewrites entry.cgi's non-CGI status lines into HTTP 200 OK.
func checkAPIError(httpStatus int, body []byte) error {
	if httpStatus != http.StatusOK && httpStatus != http.StatusPermanentRedirect && httpStatus != 308 {
		return fmt.Errorf("HTTP %d: %s", httpStatus, strings.TrimSpace(string(body)))
	}
	var envelope struct {
		Code    *int   `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &envelope); err == nil && envelope.Code != nil {
		code := *envelope.Code
		if code != 0 && code != http.StatusOK && code != 308 {
			if envelope.Message != "" {
				return fmt.Errorf("设备返回错误 (code=%d): %s", code, envelope.Message)
			}
			return fmt.Errorf("设备返回错误 (code=%d)", code)
		}
	}
	return nil
}

func (c *Client) queryUploadedOffset(ctx context.Context, endpointPath, sessionID string) (int64, error) {
	u := c.baseURL + endpointPath + "?id=" + url.QueryEscape(sessionID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "text/plain")
	req.ContentLength = 0
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err := checkAPIError(resp.StatusCode, body); err != nil {
		return 0, err
	}
	if off, ok := parseRangeEnd(body); ok {
		// system_api.cpp returns "bytes 0-0" when transmitted_length == 0
		if off == 1 {
			return 0, nil
		}
		return off, nil
	}
	return 0, fmt.Errorf("unable to parse uploaded range: %s", string(body))
}

func parseRangeEnd(body []byte) (int64, bool) {
	var res struct {
		Range string `json:"range"`
	}
	if err := json.Unmarshal(body, &res); err != nil || res.Range == "" {
		return 0, false
	}
	// Format: "bytes 0-1048575"
	parts := strings.Split(res.Range, "-")
	if len(parts) != 2 {
		return 0, false
	}
	lastByte, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
	if err != nil {
		return 0, false
	}
	return lastByte + 1, true
}

// TriggerRecovery invokes POST /system/recovery to reboot into Recovery and flash /userdata/update_ota.tar.
func (c *Client) TriggerRecovery(ctx context.Context) error {
	return c.triggerPowerAction(ctx, "/system/recovery", "触发 Recovery")
}

// TriggerReboot invokes POST /system/reboot to reboot cleanly (e.g. to apply imported config.tar).
func (c *Client) TriggerReboot(ctx context.Context) error {
	return c.triggerPowerAction(ctx, "/system/reboot", "触发设备重启")
}

// triggerPowerAction handles synchronous reboot endpoints where the board may drop off the
// network immediately after SYS_reboot before nginx writes HTTP response headers.
func (c *Client) triggerPowerAction(ctx context.Context, endpointPath, actionLabel string) error {
	reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.baseURL+endpointPath, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		// If the caller explicitly cancelled the job, propagate cancellation.
		if ctx.Err() != nil {
			return ctx.Err()
		}
		errStr := strings.ToLower(err.Error())
		// Connection refused / no route means the request never reached nginx/entry.cgi.
		if strings.Contains(errStr, "connection refused") ||
			strings.Contains(errStr, "no route") ||
			strings.Contains(errStr, "host is unreachable") {
			return err
		}
		// EOF, TCP reset, broken pipe, or awaiting-headers timeout means the board
		// accepted the POST and executed SYS_reboot before replying.
		if strings.Contains(errStr, "eof") ||
			strings.Contains(errStr, "reset by peer") ||
			strings.Contains(errStr, "forcibly closed") ||
			strings.Contains(errStr, "broken pipe") ||
			strings.Contains(errStr, "deadline exceeded") ||
			strings.Contains(errStr, "timeout") {
			return nil
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return nil
		}
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if err := checkAPIError(resp.StatusCode, body); err != nil {
		return fmt.Errorf("%s失败: %w", actionLabel, err)
	}
	return nil
}

// UpdateStatus represents /system/update-status response.
type UpdateStatus struct {
	Status         string `json:"sStatus"`
	CurrentVersion string `json:"sCurrentVersion"`
}

// GetUpdateStatus queries /system/update-status (requires login).
func (c *Client) GetUpdateStatus(ctx context.Context) (*UpdateStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/system/update-status", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if err := checkAPIError(resp.StatusCode, body); err != nil {
		return nil, err
	}
	var st UpdateStatus
	if err := json.Unmarshal(body, &st); err != nil {
		return nil, err
	}
	return &st, nil
}
