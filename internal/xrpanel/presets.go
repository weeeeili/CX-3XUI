// Package xrpanel implements the XRPanel extensions on top of the 3x-ui fork:
// protocol presets, a shared panel-domain certificate manager, subscription
// relay-address replacement, and the sing-box Hysteria2 path.
//
// It intentionally does NOT import internal/sub (internal/sub/xrpanel_relay.go
// imports this package instead), so there is no import cycle. It only depends
// on the database model and the standard library.
package xrpanel

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

// Core is the runtime that serves an inbound.
type Core string

const (
	// CoreXray serves the inbound with Xray (all presets except Hysteria2).
	CoreXray Core = "xray"
	// CoreSingBox serves the inbound with sing-box. Xray does not implement
	// the Hysteria2 server, so Hysteria2 always uses sing-box.
	CoreSingBox Core = "sing-box"
)

// Preset is one selectable protocol combination for creating an inbound and
// its first client. The frontend shows these as a dropdown; picking one fills
// the whole inbound form. Templates use placeholders that BuildInbound
// replaces with freshly generated credentials:
//
//	{{UUID}}            fresh client UUID
//	{{PASSWORD}}        fresh client password / auth string
//	{{SS_KEY}}          fresh Shadowsocks-2022 key (base64)
//	{{REALITY_PRIVKEY}} fresh Reality X25519 private key (base64url)
//	{{REALITY_PUBKEY}}  matching Reality X25519 public key (base64url)
//	{{DOMAIN}}          the shared panel domain (TLS SNI / Reality dest)
type Preset struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	NameCN         string         `json:"nameCn"`
	Protocol       model.Protocol `json:"protocol"`
	Core           Core           `json:"core"`
	PortSuggestion int            `json:"portSuggestion"`
	// RandomPort means picking this preset must NOT use PortSuggestion:
	// the caller draws a fresh port from 20000-39999 (PickRandomPort)
	// avoiding already-used ports. All presets that used to suggest 443
	// set this, because a second 443 inbound always collides on the
	// same host. PortSuggestion stays as documentation / fallback.
	RandomPort     bool   `json:"randomPort"`
	Network        string `json:"network"`
	Security       string `json:"security"`
	Flow           string `json:"flow,omitempty"`
	ClientField    string `json:"clientField"` // "uuid" | "password" | "auth"
	SettingsTmpl   string `json:"-"`
	StreamTmpl     string `json:"-"`
	Notes          string `json:"notes"`
	NeedsPanelCert bool   `json:"needsPanelCert"`
}

func (p Preset) SettingsTemplate() string       { return p.SettingsTmpl }
func (p Preset) StreamSettingsTemplate() string { return p.StreamTmpl }

// ListPresets returns the seven XRPanel presets in dropdown order.
func ListPresets() []Preset { return append([]Preset(nil), presets...) }

var presets = []Preset{
	{
		ID: "vless-reality-vision", Name: "VLESS + Reality + Vision", NameCN: "VLESS + Reality + Vision",
		Protocol: model.VLESS, Core: CoreXray, PortSuggestion: 443, RandomPort: true, Network: "tcp", Security: "reality",
		Flow: "xtls-rprx-vision", ClientField: "uuid",
		SettingsTmpl: `{"clients":[{"id":"{{UUID}}","flow":"xtls-rprx-vision","email":"{{EMAIL}}"}],"decryption":"none"}`,
		StreamTmpl:   `{"network":"tcp","security":"reality","tcpSettings":{"header":{"type":"none"}},"realitySettings":{"show":false,"dest":"{{DOMAIN}}:443","xver":0,"serverNames":["{{DOMAIN}}"],"privateKey":"{{REALITY_PRIVKEY}}","shortIds":[""],"settings":{"publicKey":"{{REALITY_PUBKEY}}","fingerprint":"chrome","serverName":"{{DOMAIN}}","spiderX":"/"}}}`,
		Notes:        "Reality 伪装目标为面板域名 {{DOMAIN}}；无需证书，抗封锁最强，推荐首选。",
	},
	{
		ID: "vless-ws-tls", Name: "VLESS + WS + TLS", NameCN: "VLESS + WS + TLS",
		Protocol: model.VLESS, Core: CoreXray, PortSuggestion: 443, RandomPort: true, Network: "ws", Security: "tls",
		ClientField: "uuid", NeedsPanelCert: true,
		SettingsTmpl: `{"clients":[{"id":"{{UUID}}","email":"{{EMAIL}}"}],"decryption":"none"}`,
		StreamTmpl:   `{"network":"ws","security":"tls","tlsSettings":{"serverName":"{{DOMAIN}}","minVersion":"1.2","maxVersion":"1.3","certificates":[{"certificateFile":"{{CERT_FILE}}","keyFile":"{{KEY_FILE}}"}]},"wsSettings":{"path":"/{{UUID8}}","headers":{"Host":"{{DOMAIN}}"}}}`,
		Notes:        "TLS 使用面板共享证书（见 cert.go），SNI 为面板域名；适合 CDN / Nginx 前置。",
	},
	{
		ID: "vless-xhttp-reality", Name: "VLESS + XHTTP + Reality", NameCN: "VLESS + XHTTP + Reality",
		Protocol: model.VLESS, Core: CoreXray, PortSuggestion: 443, RandomPort: true, Network: "xhttp", Security: "reality",
		ClientField:  "uuid",
		SettingsTmpl: `{"clients":[{"id":"{{UUID}}","email":"{{EMAIL}}"}],"decryption":"none"}`,
		StreamTmpl:   `{"network":"xhttp","security":"reality","xhttpSettings":{"path":"/{{UUID8}}","mode":"auto"},"realitySettings":{"show":false,"dest":"{{DOMAIN}}:443","xver":0,"serverNames":["{{DOMAIN}}"],"privateKey":"{{REALITY_PRIVKEY}}","shortIds":[""],"settings":{"publicKey":"{{REALITY_PUBKEY}}","fingerprint":"chrome","serverName":"{{DOMAIN}}","spiderX":"/"}}}`,
		Notes:        "XHTTP(mode auto) + Reality：新版客户端首选，兼顾分流与抗封锁；无需证书。",
	},
	{
		ID: "vmess-ws-tls", Name: "VMess + WS + TLS", NameCN: "VMess + WS + TLS",
		Protocol: model.VMESS, Core: CoreXray, PortSuggestion: 443, RandomPort: true, Network: "ws", Security: "tls",
		ClientField: "uuid", NeedsPanelCert: true,
		SettingsTmpl: `{"clients":[{"id":"{{UUID}}","alterId":0,"email":"{{EMAIL}}"}],"disableInsecureEncryption":false}`,
		StreamTmpl:   `{"network":"ws","security":"tls","tlsSettings":{"serverName":"{{DOMAIN}}","minVersion":"1.2","maxVersion":"1.3","certificates":[{"certificateFile":"{{CERT_FILE}}","keyFile":"{{KEY_FILE}}"}]},"wsSettings":{"path":"/{{UUID8}}","headers":{"Host":"{{DOMAIN}}"}}}`,
		Notes:        "兼容老客户端的 VMess 方案；TLS 使用面板共享证书。",
	},
	{
		ID: "trojan-tls", Name: "Trojan + TLS", NameCN: "Trojan + TLS",
		Protocol: model.Trojan, Core: CoreXray, PortSuggestion: 443, RandomPort: true, Network: "tcp", Security: "tls",
		ClientField: "password", NeedsPanelCert: true,
		SettingsTmpl: `{"clients":[{"password":"{{PASSWORD}}","email":"{{EMAIL}}"}]}`,
		StreamTmpl:   `{"network":"tcp","security":"tls","tlsSettings":{"serverName":"{{DOMAIN}}","minVersion":"1.2","maxVersion":"1.3","certificates":[{"certificateFile":"{{CERT_FILE}}","keyFile":"{{KEY_FILE}}"}]}}`,
		Notes:        "Trojan 密码即 {{PASSWORD}}；TLS 使用面板共享证书，流量特征接近正常 HTTPS。",
	},
	{
		ID: "shadowsocks-2022", Name: "Shadowsocks 2022", NameCN: "Shadowsocks 2022",
		Protocol: model.Shadowsocks, Core: CoreXray, PortSuggestion: 8388, RandomPort: true, Network: "tcp", Security: "none",
		ClientField:  "password",
		SettingsTmpl: `{"clients":[{"password":"{{SS_KEY}}","method":"2022-blake3-aes-128-gcm","email":"{{EMAIL}}"}],"network":"tcp,udp"}`,
		StreamTmpl:   `{"network":"tcp","security":"none"}`,
		Notes:        "2022-blake3-aes-128-gcm；{{SS_KEY}} 为随机 16 字节 base64 密钥；无需证书，UDP 需放行同端口。",
	},
	{
		ID: "hysteria2", Name: "Hysteria2", NameCN: "Hysteria2",
		Protocol: model.Hysteria, Core: CoreSingBox, PortSuggestion: 443, RandomPort: true, Network: "udp", Security: "tls",
		ClientField: "auth", NeedsPanelCert: true,
		SettingsTmpl: `{"version":2,"password":"{{PASSWORD}}"}`,
		StreamTmpl:   `{"network":"udp","security":"tls","tlsSettings":{"serverName":"{{DOMAIN}}","alpn":["h3"],"certificates":[{"certificateFile":"{{CERT_FILE}}","keyFile":"{{KEY_FILE}}"}]}}`,
		Notes:        "Xray 不支持 Hysteria2 服务端，本组合走 sing-box 核心（见 hysteria.go）；TLS 使用面板共享证书；端口随机生成（不再固定 UDP 443）。",
	},
}

// RandomPortForPreset draws a fresh random listen port for a preset,
// honouring its RandomPort flag: random-port presets draw from
// 20000-39999 avoiding `avoid`; a preset that still has a fixed
// suggestion returns that suggestion when it is not avoided.
func RandomPortForPreset(id string, avoid map[int]bool) (int, error) {
	p, err := GetPreset(id)
	if err != nil {
		return 0, err
	}
	if !p.RandomPort {
		if !avoid[p.PortSuggestion] {
			return p.PortSuggestion, nil
		}
		return 0, fmt.Errorf("xrpanel: preset %s suggests port %d which is already in use", id, p.PortSuggestion)
	}
	port := PickRandomPort(avoid)
	if port == 0 {
		return 0, fmt.Errorf("xrpanel: no free random port in 20000-39999 for preset %s", id)
	}
	return port, nil
}

// GetPreset returns a preset by id, or an error naming the valid ids.
func GetPreset(id string) (Preset, error) {
	for _, p := range presets {
		if p.ID == id {
			return p, nil
		}
	}
	ids := make([]string, 0, len(presets))
	for _, p := range presets {
		ids = append(ids, p.ID)
	}
	return Preset{}, fmt.Errorf("xrpanel: unknown preset %q, valid: %s", id, strings.Join(ids, ", "))
}

// BuildOptions controls credential/port generation for BuildInbound.
type BuildOptions struct {
	// Port overrides PortSuggestion; 0 keeps the suggestion. 0 is never a
	// valid listen port, so callers must pass a real port or leave it 0.
	// For presets with RandomPort=true, 0 means "draw a fresh random port
	// from 20000-39999 avoiding Avoid" instead of the suggestion.
	Port int
	// Avoid lists ports that must not be handed out as a random preset
	// port: existing inbound ports, reserved ports, deployed relay/rule
	// ports and the target server's SSH/panel/WireGuard ports.
	Avoid map[int]bool
	// Domain is the shared panel domain used for SNI / Reality dest.
	// Empty falls back to "panel.example.com" as an obvious placeholder.
	Domain string
	// Email is stamped into the generated client; empty keeps {{EMAIL}} out
	// (the caller fills it before saving).
	Email string
	// CertFile/KeyFile override the panel cert paths baked into TLS templates.
	// Empty keeps the {{CERT_FILE}}/{{KEY_FILE}} placeholders.
	CertFile string
	KeyFile  string
	// Remark for the inbound; empty becomes the preset name.
	Remark string
}

// BuildInbound renders a preset into a ready-to-save *model.Inbound plus its
// first client (credentials already generated). It does not touch the DB and
// does not start any core; the caller saves the inbound and restarts Xray /
// sing-box. Reality keypairs are freshly generated per call.
func BuildInbound(presetID string, opts BuildOptions) (*model.Inbound, model.Client, error) {
	p, err := GetPreset(presetID)
	if err != nil {
		return nil, model.Client{}, err
	}
	domain := opts.Domain
	if domain == "" {
		domain = "panel.example.com"
	}
	port := opts.Port
	if port == 0 {
		if p.RandomPort {
			// Presets used to all suggest 443, so a second preset inbound
			// always collided. Draw a fresh port instead; an explicit
			// opts.Port still wins, and a random draw that fails (range
			// exhausted) is a hard error, never a silent fall back to 443.
			port = PickRandomPort(opts.Avoid)
			if port == 0 {
				return nil, model.Client{}, fmt.Errorf("xrpanel: no free random port in 20000-39999 for preset %s", presetID)
			}
		} else {
			port = p.PortSuggestion
		}
	}
	if port < 1 || port > 65535 {
		return nil, model.Client{}, fmt.Errorf("xrpanel: invalid port %d for preset %s", port, presetID)
	}

	clientUUID := uuid.NewString()
	password, err := randomPassword(20)
	if err != nil {
		return nil, model.Client{}, err
	}
	ssKey, err := randomBase64Key(16)
	if err != nil {
		return nil, model.Client{}, err
	}
	priv, pub, err := realityKeypair()
	if err != nil {
		return nil, model.Client{}, err
	}
	repl := strings.NewReplacer(
		"{{UUID}}", clientUUID,
		"{{UUID8}}", strings.ReplaceAll(clientUUID[:8], "-", ""),
		"{{PASSWORD}}", password,
		"{{SS_KEY}}", ssKey,
		"{{REALITY_PRIVKEY}}", priv,
		"{{REALITY_PUBKEY}}", pub,
		"{{DOMAIN}}", domain,
		"{{EMAIL}}", opts.Email,
		"{{CERT_FILE}}", opts.CertFile,
		"{{KEY_FILE}}", opts.KeyFile,
	)
	settings := repl.Replace(p.SettingsTmpl)
	stream := repl.Replace(p.StreamTmpl)
	if !json.Valid([]byte(settings)) {
		return nil, model.Client{}, fmt.Errorf("xrpanel: preset %s produced invalid settings JSON", presetID)
	}
	if !json.Valid([]byte(stream)) {
		return nil, model.Client{}, fmt.Errorf("xrpanel: preset %s produced invalid streamSettings JSON", presetID)
	}

	remark := opts.Remark
	if remark == "" {
		remark = p.Name
	}
	inbound := &model.Inbound{
		Remark:         remark,
		Enable:         true,
		Port:           port,
		Protocol:       p.Protocol,
		Settings:       settings,
		StreamSettings: stream,
		Listen:         "0.0.0.0",
		Tag:            fmt.Sprintf("xr-%s-%d", p.ID, port),
		Sniffing:       `{"enabled":true,"destOverride":["http","tls","quic"]}`,
	}

	client := model.Client{
		ID:     clientUUID,
		Email:  opts.Email,
		Enable: true,
		Flow:   p.Flow,
	}
	switch p.ClientField {
	case "password":
		client.Password = password
		if p.Protocol == model.Shadowsocks {
			client.Password = ssKey
		}
	case "auth":
		client.Auth = password
	}
	return inbound, client, nil
}

// realityKeypair generates a fresh X25519 keypair in the base64url form
// Xray Reality expects (32 raw bytes, no padding).
func realityKeypair() (priv, pub string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(key.Bytes()), enc.EncodeToString(key.PublicKey().Bytes()), nil
}

func randomPassword(n int) (string, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b), nil
}

func randomBase64Key(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}
