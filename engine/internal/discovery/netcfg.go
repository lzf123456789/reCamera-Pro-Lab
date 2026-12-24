package discovery

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"recamera-ota-engine/internal/netif"
)

// MulticastNetConfigRequest specifies parameters for L2 multicast encrypted cross-subnet IP modification.
type MulticastNetConfigRequest struct {
	HostIface     netif.InterfaceInfo
	MulticastAddr string
	Port          int
	TargetMAC     string
	Password      string
	Method        string // "static" | "dhcp"
	IP            string
	Netmask       string
	Gateway       string
	DNS1          string
	DNS2          string
}

// MulticastNetConfigResult reports the device's reply to an L2 encrypted IP modification request.
type MulticastNetConfigResult struct {
	OK        bool   `json:"ok"`
	AppliedIP string `json:"appliedIp"`
	Message   string `json:"message"`
}

type netChallengeReq struct {
	Type         string `json:"type"`
	ProtoVersion int    `json:"protoVersion"`
	UUID         string `json:"uuid"`
	MAC          string `json:"mac"`
}

type netChallengeResp struct {
	Type         string `json:"type"`
	ProtoVersion int    `json:"protoVersion"`
	UUID         string `json:"uuid"`
	MAC          string `json:"mac"`
	Nonce        string `json:"nonce"`
	PubKeyDerB64 string `json:"pubKeyDerB64"`
}

type netSetPlain struct {
	N  string `json:"n"`
	P  string `json:"p"`
	M  string `json:"m"`
	IP string `json:"ip,omitempty"`
	NM string `json:"nm,omitempty"`
	GW string `json:"gw,omitempty"`
	D1 string `json:"d1,omitempty"`
	D2 string `json:"d2,omitempty"`
}

type netSetReq struct {
	Type         string `json:"type"`
	ProtoVersion int    `json:"protoVersion"`
	UUID         string `json:"uuid"`
	MAC          string `json:"mac"`
	Enc          string `json:"enc"`
}

type netSetResp struct {
	Type         string `json:"type"`
	ProtoVersion int    `json:"protoVersion"`
	UUID         string `json:"uuid"`
	MAC          string `json:"mac"`
	OK           bool   `json:"ok"`
	IP           string `json:"ip"`
	Message      string `json:"message"`
}

// MulticastSetIP performs a 2-step L2 multicast RSA-encrypted challenge-response IP change
// targeted strictly by device MAC address, working even when the device is on a different subnet.
func MulticastSetIP(ctx context.Context, req MulticastNetConfigRequest) (*MulticastNetConfigResult, error) {
	targetMAC := strings.ToLower(strings.TrimSpace(req.TargetMAC))
	if targetMAC == "" || strings.HasPrefix(targetMAC, "manual-") {
		return nil, fmt.Errorf("跨网段组播改 IP 需要真实设备 MAC 地址（请先通过组播扫描发现设备）")
	}
	if req.Password == "" {
		return nil, fmt.Errorf("跨网段组播改 IP 需要管理员密码，请先填写默认凭证或该机独立凭证")
	}
	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method != "static" && method != "dhcp" {
		return nil, fmt.Errorf("无效网络模式: %q", req.Method)
	}
	if req.MulticastAddr == "" {
		req.MulticastAddr = DefaultMulticastAddr
	}
	if req.Port <= 0 {
		req.Port = DefaultMulticastPort
	}

	hostIP := net.ParseIP(req.HostIface.IP).To4()
	if hostIP == nil {
		return nil, fmt.Errorf("invalid host IPv4: %s", req.HostIface.IP)
	}
	mcastIP := net.ParseIP(req.MulticastAddr).To4()
	if mcastIP == nil {
		return nil, fmt.Errorf("invalid multicast IPv4: %s", req.MulticastAddr)
	}

	conn, err := openMulticastSocket(hostIP, mcastIP, req.Port, DefaultRcvBufBytes)
	if err != nil {
		return nil, fmt.Errorf("打开组播通道失败: %w", err)
	}
	defer conn.Close()

	dst := &net.UDPAddr{IP: mcastIP, Port: req.Port}

	// Step 1: Request one-time nonce + RSA public key from the target MAC
	chalUUID := newUUID()
	chalPayload, _ := json.Marshal(netChallengeReq{
		Type:         "recamera_net_challenge",
		ProtoVersion: 1,
		UUID:         chalUUID,
		MAC:          targetMAC,
	})

	var chalResp *netChallengeResp
	buf := make([]byte, 4096)
	for attempt := 0; attempt < 3 && chalResp == nil; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		_, _ = conn.WriteToUDP(chalPayload, dst)
		waitUntil := time.Now().Add(1100 * time.Millisecond)
		for time.Now().Before(waitUntil) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			_ = conn.SetReadDeadline(waitUntil)
			n, _, rerr := conn.ReadFromUDP(buf)
			if rerr != nil {
				break
			}
			var cand netChallengeResp
			if json.Unmarshal(buf[:n], &cand) != nil {
				continue
			}
			if cand.Type == "recamera_net_challenge_resp" &&
				cand.UUID == chalUUID &&
				strings.EqualFold(cand.MAC, targetMAC) &&
				cand.Nonce != "" && cand.PubKeyDerB64 != "" {
				chalResp = &cand
				break
			}
		}
	}
	if chalResp == nil {
		return nil, fmt.Errorf("设备 %s 未响应二层组播改 IP 挑战（请确认设备在线、同交换机广播域且已更新新版 discoverd）", targetMAC)
	}

	pubDER, err := base64.StdEncoding.DecodeString(chalResp.PubKeyDerB64)
	if err != nil {
		return nil, fmt.Errorf("解析设备公钥 Base64 失败: %w", err)
	}
	pubAny, err := x509.ParsePKIXPublicKey(pubDER)
	if err != nil {
		return nil, fmt.Errorf("解析设备 RSA 公钥失败: %w", err)
	}
	rsaPub, ok := pubAny.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("设备公钥类型无效")
	}

	plain := netSetPlain{
		N:  chalResp.Nonce,
		P:  req.Password,
		M:  method,
		IP: strings.TrimSpace(req.IP),
		NM: strings.TrimSpace(req.Netmask),
		GW: strings.TrimSpace(req.Gateway),
		D1: strings.TrimSpace(req.DNS1),
		D2: strings.TrimSpace(req.DNS2),
	}
	plainBytes, err := json.Marshal(plain)
	if err != nil {
		return nil, err
	}
	cipherBytes, err := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, plainBytes)
	if err != nil {
		return nil, fmt.Errorf("RSA 加密改 IP 载荷失败: %w", err)
	}

	// Step 2: Send encrypted set-IP command and wait for L2 multicast acknowledgement
	setUUID := newUUID()
	setPayload, _ := json.Marshal(netSetReq{
		Type:         "recamera_net_set",
		ProtoVersion: 1,
		UUID:         setUUID,
		MAC:          targetMAC,
		Enc:          base64.StdEncoding.EncodeToString(cipherBytes),
	})
	if _, err := conn.WriteToUDP(setPayload, dst); err != nil {
		return nil, fmt.Errorf("发送组播改 IP 指令失败: %w", err)
	}

	waitDeadline := time.Now().Add(15 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(waitDeadline) {
		waitDeadline = ctxDeadline
	}

	for time.Now().Before(waitDeadline) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		step := time.Now().Add(500 * time.Millisecond)
		if step.After(waitDeadline) {
			step = waitDeadline
		}
		_ = conn.SetReadDeadline(step)
		n, _, rerr := conn.ReadFromUDP(buf)
		if rerr != nil {
			if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
				continue
			}
			continue
		}
		var resp netSetResp
		if json.Unmarshal(buf[:n], &resp) != nil {
			continue
		}
		if resp.Type == "recamera_net_set_resp" &&
			resp.UUID == setUUID &&
			strings.EqualFold(resp.MAC, targetMAC) {
			if !resp.OK {
				msg := resp.Message
				if msg == "" {
					msg = "设备拒绝修改 IP"
				}
				return &MulticastNetConfigResult{OK: false, Message: msg}, fmt.Errorf("%s", msg)
			}
			applied := strings.TrimSpace(resp.IP)
			if applied == "" && method == "static" {
				applied = req.IP
			}
			return &MulticastNetConfigResult{
				OK:        true,
				AppliedIP: applied,
				Message:   resp.Message,
			}, nil
		}
	}

	return nil, fmt.Errorf("等待设备 %s 组播改 IP 确认超时（请刷新设备检查是否已生效）", targetMAC)
}
