package lab

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"clivpn/internal/capability"
	"clivpn/internal/profile"
)

const (
	// RendererVersion identifies Milestone 4's strict deterministic laboratory
	// configuration renderer for Xray-core and sing-box.
	RendererVersion = "lab-renderer/v2"

	DefaultContainerServerPort = 18443
	DefaultContainerSocksPort  = 18080
	DefaultContainerCertDir    = "/lab"
)

// RenderOptions parameterizes loopback ports and certificate mount paths inside
// an isolated runtime container without introducing external or production inputs.
type RenderOptions struct {
	ServerPort       int
	SocksPort        int
	CertDirInRuntime string
	Now              time.Time
}

// RenderedBundle holds complete server + client core configurations alongside
// ephemeral self-signed loopback TLS credentials and explicit field coverage.
type RenderedBundle struct {
	RendererVersion       string                     `json:"renderer_version"`
	CoreFamily            capability.CoreFamily      `json:"core_family"`
	Protocol              capability.ProtocolFamily  `json:"protocol"`
	Transport             capability.TransportFamily `json:"transport"`
	Security              string                     `json:"security"`
	ServerPort            int                        `json:"server_port"`
	SocksPort             int                        `json:"socks_port"`
	ServerConfigJSON      []byte                     `json:"-"`
	ClientConfigJSON      []byte                     `json:"-"`
	ServerConfigSHA256    string                     `json:"server_config_sha256"`
	ClientConfigSHA256    string                     `json:"client_config_sha256"`
	CertPEM               []byte                     `json:"-"`
	KeyPEM                []byte                     `json:"-"`
	CertSHA256            string                     `json:"cert_sha256,omitempty"`
	MappedFields          []string                   `json:"mapped_fields"`
	RequiresPrivilegedTun bool                       `json:"requires_privileged_tun,omitempty"`
}

// Materialize writes server.json, client.json, and ephemeral TLS credentials into
// dir and applies container-readable (UID 65534) read-only mount permissions.
func (b RenderedBundle) Materialize(dir string) (serverPath, clientPath string, err error) {
	if err := ValidatePathSafe(dir, nil); err != nil {
		return "", "", err
	}
	serverPath = filepath.Join(dir, "server.json")
	clientPath = filepath.Join(dir, "client.json")
	if err := os.WriteFile(serverPath, b.ServerConfigJSON, 0o644); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(clientPath, b.ClientConfigJSON, 0o644); err != nil {
		return "", "", err
	}
	files := []string{serverPath, clientPath}
	if len(b.CertPEM) > 0 && len(b.KeyPEM) > 0 {
		certPath := filepath.Join(dir, "server.crt")
		keyPath := filepath.Join(dir, "server.key")
		if err := os.WriteFile(certPath, b.CertPEM, 0o644); err != nil {
			return "", "", err
		}
		if err := os.WriteFile(keyPath, b.KeyPEM, 0o644); err != nil {
			return "", "", err
		}
		files = append(files, certPath, keyPath)
	}
	if err := SetContainerReadable(dir, files...); err != nil {
		return "", "", err
	}
	return serverPath, clientPath, nil
}

// RenderCoreConfigs strictly translates an immutable laboratory ProfileRevision
// into complete server and client configurations for Xray-core or sing-box.
// Every unrecognized, unmapped, or incomplete field fails explicitly rather than
// silently falling back to insecure or empty defaults.
func RenderCoreConfigs(rev profile.ProfileRevision, opts RenderOptions) (RenderedBundle, error) {
	core := capability.NormalizeCore(string(rev.CoreFamily))
	proto := capability.NormalizeProtocol(string(rev.Protocol))
	trans := capability.NormalizeTransport(string(rev.Transport))
	spec := rev.Spec

	if core != capability.CoreXray && core != capability.CoreSingBox {
		return RenderedBundle{}, fmt.Errorf("lab_renderer: unsupported core_family %q", rev.CoreFamily)
	}
	if len(spec.ExtraFields) > 0 {
		keys := make([]string, 0, len(spec.ExtraFields))
		for k := range spec.ExtraFields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return RenderedBundle{}, fmt.Errorf("lab_renderer: unmapped extra_fields forbidden in runtime config: %s", strings.Join(keys, ","))
	}
	if spec.Port <= 0 || spec.Port > 65535 {
		return RenderedBundle{}, fmt.Errorf("lab_renderer: invalid spec.port %d", spec.Port)
	}

	sec := strings.ToLower(strings.TrimSpace(spec.Security))
	if sec == "" {
		return RenderedBundle{}, fmt.Errorf("lab_renderer: spec.security is required")
	}
	switch sec {
	case "none", "tls":
	case "reality":
		return RenderedBundle{}, fmt.Errorf("lab_renderer: reality security requires explicit keypair/short_id/dest fields not present in lab-profile/v1 (refusing silent downgrade)")
	default:
		return RenderedBundle{}, fmt.Errorf("lab_renderer: unsupported security %q", spec.Security)
	}

	// Validate protocol-specific fields strictly.
	switch proto {
	case capability.ProtoVLESS, capability.ProtoVMess, capability.ProtoTrojan, capability.ProtoShadowsocks, capability.ProtoHysteria2, capability.ProtoWireGuard:
	default:
		return RenderedBundle{}, fmt.Errorf("lab_renderer: unsupported protocol %q", rev.Protocol)
	}
	if proto == capability.ProtoShadowsocks && strings.TrimSpace(spec.Cipher) == "" {
		return RenderedBundle{}, fmt.Errorf("lab_renderer: shadowsocks requires explicit spec.cipher")
	}
	if proto == capability.ProtoHysteria2 {
		if core != capability.CoreSingBox {
			return RenderedBundle{}, fmt.Errorf("lab_renderer: hysteria2 is unsupported on %s", core)
		}
		if trans != capability.TransQUIC {
			return RenderedBundle{}, fmt.Errorf("lab_renderer: hysteria2 requires QUIC transport, got %q", trans)
		}
		if sec != "tls" {
			return RenderedBundle{}, fmt.Errorf("lab_renderer: hysteria2 requires tls security")
		}
		if spec.UpMbps == nil || *spec.UpMbps <= 0 || spec.DownMbps == nil || *spec.DownMbps <= 0 {
			return RenderedBundle{}, fmt.Errorf("lab_renderer: hysteria2 requires positive up_mbps and down_mbps")
		}
	}
	if proto == capability.ProtoWireGuard {
		if spec.WireGuardMTU == nil || *spec.WireGuardMTU < 1280 || *spec.WireGuardMTU > 1500 {
			return RenderedBundle{}, fmt.Errorf("lab_renderer: wireguard requires wireguard_mtu in [1280,1500]")
		}
	}
	if proto == capability.ProtoTrojan && sec != "tls" {
		return RenderedBundle{}, fmt.Errorf("lab_renderer: trojan requires tls security")
	}
	if proto == capability.ProtoVMess && core != capability.CoreXray {
		return RenderedBundle{}, fmt.Errorf("lab_renderer: vmess laboratory renderer targets xray-core only")
	}
	if trans == capability.TransXHTTP && core != capability.CoreXray {
		return RenderedBundle{}, fmt.Errorf("lab_renderer: xhttp transport is xray-core specific")
	}
	if trans == capability.TransXHTTP && strings.TrimSpace(spec.XHTTPPath) == "" {
		return RenderedBundle{}, fmt.Errorf("lab_renderer: xhttp transport requires spec.xhttp_path")
	}
	if trans == capability.TransgRPC && strings.TrimSpace(spec.GRPCServiceName) == "" {
		return RenderedBundle{}, fmt.Errorf("lab_renderer: grpc transport requires spec.grpc_service_name")
	}
	if strings.TrimSpace(spec.Flow) != "" {
		if spec.Flow != "xtls-rprx-vision" || proto != capability.ProtoVLESS || trans != capability.TransTCP || sec != "tls" {
			return RenderedBundle{}, fmt.Errorf("lab_renderer: flow %q requires VLESS/TCP with TLS", spec.Flow)
		}
	}
	if proto == capability.ProtoVMess && spec.AlterID != nil && *spec.AlterID != 0 {
		return RenderedBundle{}, fmt.Errorf("lab_renderer: non-zero VMess alter_id=%d is deprecated and forbidden", *spec.AlterID)
	}

	srvPort := opts.ServerPort
	if srvPort <= 0 {
		srvPort = DefaultContainerServerPort
	}
	socksPort := opts.SocksPort
	if socksPort <= 0 {
		socksPort = DefaultContainerSocksPort
	}
	if srvPort == socksPort {
		return RenderedBundle{}, fmt.Errorf("lab_renderer: server_port and socks_port must differ")
	}
	certDir := strings.TrimSpace(opts.CertDirInRuntime)
	if certDir == "" {
		certDir = DefaultContainerCertDir
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	sni := "localhost"
	if trimmedSNI := strings.TrimSpace(spec.ServerName); trimmedSNI != "" {
		// Inside air-gapped lab containers no DNS leaves loopback; SAN includes both localhost & SNI safely.
		sni = trimmedSNI
	}

	mapped := []string{"port", "security", "credential_ref", "protocol", "transport"}
	if strings.TrimSpace(spec.ServerName) != "" {
		mapped = append(mapped, "server_name")
	}
	if strings.TrimSpace(spec.Flow) != "" {
		mapped = append(mapped, "flow")
	}
	if strings.TrimSpace(spec.WSPath) != "" {
		mapped = append(mapped, "ws_path")
	}
	if strings.TrimSpace(spec.GRPCServiceName) != "" {
		mapped = append(mapped, "grpc_service_name")
	}
	if strings.TrimSpace(spec.HTTPUpgradePath) != "" {
		mapped = append(mapped, "httpupgrade_path")
	}
	if strings.TrimSpace(spec.XHTTPPath) != "" {
		mapped = append(mapped, "xhttp_path")
	}
	if strings.TrimSpace(spec.XHTTPMode) != "" {
		mapped = append(mapped, "xhttp_mode")
	}
	if spec.AlterID != nil {
		mapped = append(mapped, "alter_id")
	}
	if strings.TrimSpace(spec.Cipher) != "" {
		mapped = append(mapped, "cipher")
	}
	if spec.WireGuardMTU != nil {
		mapped = append(mapped, "wireguard_mtu")
	}
	if spec.UpMbps != nil {
		mapped = append(mapped, "up_mbps")
	}
	if spec.DownMbps != nil {
		mapped = append(mapped, "down_mbps")
	}

	var certPEM, keyPEM []byte
	var certSHA string
	if sec == "tls" {
		var err error
		certPEM, keyPEM, err = generateEphemeralLoopbackCert(sni, now)
		if err != nil {
			return RenderedBundle{}, fmt.Errorf("lab_renderer: ephemeral TLS cert: %w", err)
		}
		cs := sha256.Sum256(certPEM)
		certSHA = hex.EncodeToString(cs[:])
	}

	if proto == capability.ProtoWireGuard {
		// WireGuard tunnel requires TUN device / CAP_NET_ADMIN not permitted in rootless cap-drop=ALL proxy container.
		wgNote, err := renderWireGuardMetadataConfig(core, srvPort, *spec.WireGuardMTU)
		if err != nil {
			return RenderedBundle{}, err
		}
		srvSum := sha256.Sum256(wgNote)
		return RenderedBundle{
			RendererVersion:       RendererVersion,
			CoreFamily:            core,
			Protocol:              proto,
			Transport:             trans,
			Security:              sec,
			ServerPort:            srvPort,
			SocksPort:             socksPort,
			ServerConfigJSON:      wgNote,
			ClientConfigJSON:      wgNote,
			ServerConfigSHA256:    hex.EncodeToString(srvSum[:]),
			ClientConfigSHA256:    hex.EncodeToString(srvSum[:]),
			MappedFields:          mapped,
			RequiresPrivilegedTun: true,
		}, nil
	}

	ephemeralUUID, err := randomUUIDv4()
	if err != nil {
		return RenderedBundle{}, fmt.Errorf("lab_renderer: generate ephemeral uuid: %w", err)
	}
	ssPassword := ""
	if proto == capability.ProtoShadowsocks {
		ssPassword, err = generateShadowsocksKey(spec.Cipher)
		if err != nil {
			return RenderedBundle{}, err
		}
	}

	var srvObj, cliObj map[string]any
	switch core {
	case capability.CoreXray:
		srvObj, cliObj, err = buildXrayPair(proto, trans, sec, spec, sni, certDir, srvPort, socksPort, ephemeralUUID, ssPassword)
	case capability.CoreSingBox:
		srvObj, cliObj, err = buildSingBoxPair(proto, trans, sec, spec, sni, certDir, srvPort, socksPort, ephemeralUUID, ssPassword)
	}
	if err != nil {
		return RenderedBundle{}, err
	}

	srvRaw, err := json.MarshalIndent(srvObj, "", "  ")
	if err != nil {
		return RenderedBundle{}, err
	}
	cliRaw, err := json.MarshalIndent(cliObj, "", "  ")
	if err != nil {
		return RenderedBundle{}, err
	}
	sHash := sha256.Sum256(srvRaw)
	cHash := sha256.Sum256(cliRaw)

	return RenderedBundle{
		RendererVersion:    RendererVersion,
		CoreFamily:         core,
		Protocol:           proto,
		Transport:          trans,
		Security:           sec,
		ServerPort:         srvPort,
		SocksPort:          socksPort,
		ServerConfigJSON:   srvRaw,
		ClientConfigJSON:   cliRaw,
		ServerConfigSHA256: hex.EncodeToString(sHash[:]),
		ClientConfigSHA256: hex.EncodeToString(cHash[:]),
		CertPEM:            certPEM,
		KeyPEM:             keyPEM,
		CertSHA256:         certSHA,
		MappedFields:       mapped,
	}, nil
}

func buildXrayPair(
	proto capability.ProtocolFamily,
	trans capability.TransportFamily,
	sec string,
	spec profile.ConfigSpec,
	sni, certDir string,
	srvPort, socksPort int,
	uuidStr, ssPassword string,
) (srv map[string]any, cli map[string]any, err error) {
	srvStream, cliStream, err := buildXrayStreamSettings(trans, sec, spec, sni, certDir)
	if err != nil {
		return nil, nil, err
	}

	var inSettings, outSettings map[string]any
	switch proto {
	case capability.ProtoVLESS:
		clientEntry := map[string]any{"id": uuidStr}
		outUser := map[string]any{"id": uuidStr, "encryption": "none"}
		if strings.TrimSpace(spec.Flow) != "" {
			clientEntry["flow"] = spec.Flow
			outUser["flow"] = spec.Flow
		}
		inSettings = map[string]any{"clients": []any{clientEntry}, "decryption": "none"}
		outSettings = map[string]any{"vnext": []any{map[string]any{
			"address": "127.0.0.1", "port": srvPort, "users": []any{outUser},
		}}}
	case capability.ProtoVMess:
		inSettings = map[string]any{"clients": []any{map[string]any{"id": uuidStr, "alterId": 0}}}
		outSettings = map[string]any{"vnext": []any{map[string]any{
			"address": "127.0.0.1", "port": srvPort, "users": []any{map[string]any{"id": uuidStr, "security": "auto"}},
		}}}
	case capability.ProtoTrojan:
		inSettings = map[string]any{"clients": []any{map[string]any{"password": uuidStr}}}
		outSettings = map[string]any{"servers": []any{map[string]any{
			"address": "127.0.0.1", "port": srvPort, "password": uuidStr,
		}}}
	case capability.ProtoShadowsocks:
		inSettings = map[string]any{"method": spec.Cipher, "password": ssPassword, "network": "tcp,udp"}
		outSettings = map[string]any{"servers": []any{map[string]any{
			"address": "127.0.0.1", "port": srvPort, "method": spec.Cipher, "password": ssPassword,
		}}}
	default:
		return nil, nil, fmt.Errorf("lab_renderer: xray unsupported protocol %q", proto)
	}

	protoName := strings.ToLower(string(proto))
	srv = map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"tag":            "in-lab",
			"listen":         "127.0.0.1",
			"port":           srvPort,
			"protocol":       protoName,
			"settings":       inSettings,
			"streamSettings": srvStream,
		}},
		"outbounds": []any{
			map[string]any{
				"protocol": "freedom",
				"tag":      "direct-loopback",
				"settings": map[string]any{
					"finalRules": []any{
						map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32", "::1/128"}},
						map[string]any{"action": "block", "network": "tcp,udp"},
					},
				},
			},
			map[string]any{"protocol": "blackhole", "tag": "blocked"},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{
				map[string]any{"type": "field", "ip": []string{"127.0.0.1/32", "::1/128"}, "outboundTag": "direct-loopback"},
				map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "blocked"},
			},
		},
	}

	cli = map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"tag":      "socks-in",
			"listen":   "127.0.0.1",
			"port":     socksPort,
			"protocol": "socks",
			"settings": map[string]any{"auth": "noauth", "udp": false},
		}},
		"outbounds": []any{map[string]any{
			"tag":            "proxy",
			"protocol":       protoName,
			"settings":       outSettings,
			"streamSettings": cliStream,
		}},
	}
	return srv, cli, nil
}

func buildXrayStreamSettings(trans capability.TransportFamily, sec string, spec profile.ConfigSpec, sni, certDir string) (srv, cli map[string]any, err error) {
	srv = map[string]any{"security": sec}
	cli = map[string]any{"security": sec}
	switch trans {
	case capability.TransTCP:
		srv["network"] = "tcp"
		cli["network"] = "tcp"
	case capability.TransWebSocket:
		p := strings.TrimSpace(spec.WSPath)
		if p == "" {
			p = "/ws"
		}
		srv["network"] = "ws"
		cli["network"] = "ws"
		srv["wsSettings"] = map[string]any{"path": p}
		cli["wsSettings"] = map[string]any{"path": p}
	case capability.TransgRPC:
		srv["network"] = "grpc"
		cli["network"] = "grpc"
		srv["grpcSettings"] = map[string]any{"serviceName": spec.GRPCServiceName}
		cli["grpcSettings"] = map[string]any{"serviceName": spec.GRPCServiceName}
	case capability.TransHTTPUpgrade:
		p := strings.TrimSpace(spec.HTTPUpgradePath)
		if p == "" {
			p = "/upgrade"
		}
		srv["network"] = "httpupgrade"
		cli["network"] = "httpupgrade"
		srv["httpupgradeSettings"] = map[string]any{"path": p}
		cli["httpupgradeSettings"] = map[string]any{"path": p}
	case capability.TransXHTTP:
		mode := strings.TrimSpace(spec.XHTTPMode)
		if mode == "" {
			mode = "auto"
		}
		srv["network"] = "xhttp"
		cli["network"] = "xhttp"
		srv["xhttpSettings"] = map[string]any{"path": spec.XHTTPPath, "mode": mode}
		cli["xhttpSettings"] = map[string]any{"path": spec.XHTTPPath, "mode": mode}
	default:
		return nil, nil, fmt.Errorf("lab_renderer: xray unsupported transport %q", trans)
	}

	if sec == "tls" {
		certFile := filepath.ToSlash(filepath.Join(certDir, "server.crt"))
		keyFile := filepath.ToSlash(filepath.Join(certDir, "server.key"))
		srv["tlsSettings"] = map[string]any{
			"serverName": sni,
			"certificates": []any{map[string]any{
				"certificateFile": certFile,
				"keyFile":         keyFile,
			}},
		}
		cli["tlsSettings"] = map[string]any{
			"serverName": sni,
			"certificates": []any{map[string]any{
				"usage":           "verify",
				"certificateFile": certFile,
			}},
		}
	}
	return srv, cli, nil
}

func buildSingBoxPair(
	proto capability.ProtocolFamily,
	trans capability.TransportFamily,
	sec string,
	spec profile.ConfigSpec,
	sni, certDir string,
	srvPort, socksPort int,
	uuidStr, ssPassword string,
) (srv map[string]any, cli map[string]any, err error) {
	inb := map[string]any{
		"tag":         "in-lab",
		"listen":      "127.0.0.1",
		"listen_port": srvPort,
	}
	outb := map[string]any{
		"tag":         "proxy",
		"server":      "127.0.0.1",
		"server_port": srvPort,
	}

	switch proto {
	case capability.ProtoVLESS:
		inb["type"] = "vless"
		outb["type"] = "vless"
		u := map[string]any{"uuid": uuidStr}
		if strings.TrimSpace(spec.Flow) != "" {
			u["flow"] = spec.Flow
			outb["flow"] = spec.Flow
		}
		inb["users"] = []any{u}
		outb["uuid"] = uuidStr
	case capability.ProtoTrojan:
		inb["type"] = "trojan"
		outb["type"] = "trojan"
		inb["users"] = []any{map[string]any{"password": uuidStr}}
		outb["password"] = uuidStr
	case capability.ProtoShadowsocks:
		inb["type"] = "shadowsocks"
		outb["type"] = "shadowsocks"
		inb["method"] = spec.Cipher
		inb["password"] = ssPassword
		outb["method"] = spec.Cipher
		outb["password"] = ssPassword
	case capability.ProtoHysteria2:
		inb["type"] = "hysteria2"
		outb["type"] = "hysteria2"
		inb["up_mbps"] = *spec.UpMbps
		inb["down_mbps"] = *spec.DownMbps
		inb["users"] = []any{map[string]any{"password": uuidStr}}
		outb["up_mbps"] = *spec.UpMbps
		outb["down_mbps"] = *spec.DownMbps
		outb["password"] = uuidStr
	default:
		return nil, nil, fmt.Errorf("lab_renderer: sing-box unsupported protocol %q", proto)
	}

	switch trans {
	case capability.TransTCP:
		if proto == capability.ProtoHysteria2 {
			return nil, nil, fmt.Errorf("lab_renderer: hysteria2 requires QUIC transport")
		}
	case capability.TransQUIC:
		if proto != capability.ProtoHysteria2 {
			return nil, nil, fmt.Errorf("lab_renderer: sing-box QUIC transport only valid for hysteria2/wireguard here, got %q", proto)
		}
	case capability.TransWebSocket:
		p := strings.TrimSpace(spec.WSPath)
		if p == "" {
			p = "/ws"
		}
		tr := map[string]any{"type": "ws", "path": p}
		inb["transport"] = tr
		outb["transport"] = tr
	case capability.TransgRPC:
		tr := map[string]any{"type": "grpc", "service_name": spec.GRPCServiceName}
		inb["transport"] = tr
		outb["transport"] = tr
	default:
		return nil, nil, fmt.Errorf("lab_renderer: sing-box unsupported transport %q", trans)
	}

	if sec == "tls" {
		certFile := filepath.ToSlash(filepath.Join(certDir, "server.crt"))
		keyFile := filepath.ToSlash(filepath.Join(certDir, "server.key"))
		inb["tls"] = map[string]any{
			"enabled":          true,
			"server_name":      sni,
			"certificate_path": certFile,
			"key_path":         keyFile,
		}
		outb["tls"] = map[string]any{
			"enabled":          true,
			"server_name":      sni,
			"certificate_path": certFile,
			"insecure":         false,
		}
	}

	srv = map[string]any{
		"log":       map[string]any{"level": "warn"},
		"inbounds":  []any{inb},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route": map[string]any{
			"rules": []any{
				map[string]any{"ip_cidr": []string{"127.0.0.1/32", "::1/128"}, "action": "route", "outbound": "direct"},
				map[string]any{"action": "reject"},
			},
			"final": "direct",
		},
	}

	cli = map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{map[string]any{
			"type":        "socks",
			"tag":         "socks-in",
			"listen":      "127.0.0.1",
			"listen_port": socksPort,
		}},
		"outbounds": []any{
			outb,
			map[string]any{"type": "direct", "tag": "direct"},
		},
	}
	return srv, cli, nil
}

func renderWireGuardMetadataConfig(core capability.CoreFamily, port, mtu int) ([]byte, error) {
	priv := base64.StdEncoding.EncodeToString(make([]byte, 32))
	pub := base64.StdEncoding.EncodeToString(make([]byte, 32))
	obj := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"outbounds": []any{map[string]any{
			"protocol": "wireguard",
			"settings": map[string]any{
				"secretKey": priv,
				"address":   []string{"10.255.0.2/32"},
				"mtu":       mtu,
				"peers": []any{map[string]any{
					"publicKey": pub,
					"endpoint":  fmt.Sprintf("127.0.0.1:%d", port),
				}},
			},
		}},
	}
	if core == capability.CoreSingBox {
		obj = map[string]any{
			"log": map[string]any{"level": "warn"},
			"outbounds": []any{map[string]any{
				"type":            "wireguard",
				"tag":             "wg-lab",
				"server":          "127.0.0.1",
				"server_port":     port,
				"local_address":   []string{"10.255.0.2/32"},
				"private_key":     priv,
				"peer_public_key": pub,
				"mtu":             mtu,
			}},
		}
	}
	return json.MarshalIndent(obj, "", "  ")
}

func generateEphemeralLoopbackCert(sni string, now time.Time) (certPEM, keyPEM []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, err
	}
	dnsNames := []string{"localhost"}
	if sni != "" && !strings.EqualFold(sni, "localhost") && net.ParseIP(sni) == nil {
		dnsNames = append(dnsNames, sni)
	}
	tpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   dnsNames[0],
			Organization: []string{"CLIVPN Ephemeral Lab Loopback"},
		},
		NotBefore:             now.Add(-2 * time.Minute),
		NotAfter:              now.Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

func randomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func generateShadowsocksKey(cipher string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(cipher)) {
	case "2022-blake3-aes-128-gcm":
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(b[:]), nil
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(b[:]), nil
	default:
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		return hex.EncodeToString(b[:]), nil
	}
}
