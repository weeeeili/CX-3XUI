// Package xrpanel — Hysteria2 via sing-box (hysteria.go).
//
// Xray does not implement a Hysteria2 server, so the Hysteria2 preset runs
// on the sing-box core. This file builds the sing-box inbound JSON, the
// hysteria2:// share link, and the sing-box outbound block a subscription
// client needs. TLS always uses the shared panel certificate (cert.go);
// Hysteria2 creation is blocked while that certificate is not ready.
package xrpanel

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// Hysteria2Config is the full server-side configuration for one Hysteria2
// inbound served by sing-box.
type Hysteria2Config struct {
	Port     int    `json:"port"`
	Password string `json:"password"` // client auth password
	Domain   string `json:"domain"`   // SNI / masquerade host = panel domain
	CertFile string `json:"certFile"`
	KeyFile  string `json:"keyFile"`
	// MasqueradeURL is the URL sing-box returns to non-Hysteria2 HTTP
	// probes (default https://<domain>/). Empty keeps the default.
	MasqueradeURL string `json:"masqueradeUrl,omitempty"`
	// ObfsPassword enables salamander obfuscation; empty disables it.
	ObfsPassword string `json:"obfsPassword,omitempty"`
	// ALPN defaults to ["h3"].
	ALPN []string `json:"alpn,omitempty"`
}

// Validate checks the config and that the shared panel certificate is
// ready. A missing certificate is a hard error: no link is emitted.
// certFile/keyFile come from 3x-ui's own SettingService (GetCertFile /
// GetKeyFile) — this package does not manage certificates.
func (c Hysteria2Config) Validate(certFile, keyFile string) error {
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("xrpanel: hysteria2 invalid port %d", c.Port)
	}
	if strings.TrimSpace(c.Password) == "" {
		return fmt.Errorf("xrpanel: hysteria2 password is empty")
	}
	if strings.TrimSpace(c.Domain) == "" {
		return fmt.Errorf("xrpanel: hysteria2 domain (panel domain) is empty")
	}
	if err := CertPairReady(certFile, keyFile); err != nil {
		return fmt.Errorf("xrpanel: hysteria2 needs the shared panel certificate: %w", err)
	}
	return nil
}

// SingBoxInbound renders the sing-box "inbounds" entry for this server.
// The caller inserts it into the sing-box config's inbounds array.
func (c Hysteria2Config) SingBoxInbound() (string, error) {
	alpn := c.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	masq := c.MasqueradeURL
	if masq == "" {
		masq = "https://" + c.Domain + "/"
	}
	inbound := map[string]any{
		"type":        "hysteria2",
		"tag":         fmt.Sprintf("hysteria2-%d", c.Port),
		"listen":      "::",
		"listen_port": c.Port,
		"users": []any{
			map[string]any{"password": c.Password},
		},
		"tls": map[string]any{
			"enabled":          true,
			"server_name":      c.Domain,
			"alpn":             alpn,
			"certificate_path": c.CertFile,
			"key_path":         c.KeyFile,
		},
		"masquerade": masq,
	}
	if c.ObfsPassword != "" {
		inbound["obfs"] = map[string]any{"type": "salamander", "password": c.ObfsPassword}
	}
	raw, err := json.MarshalIndent(inbound, "", "  ")
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// SingBoxOutbound renders the sing-box client "outbounds" entry for a
// subscriber connecting to this server at address.
func (c Hysteria2Config) SingBoxOutbound(address, remark string) (string, error) {
	alpn := c.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	outbound := map[string]any{
		"type":        "hysteria2",
		"tag":         remark,
		"server":      address,
		"server_port": c.Port,
		"password":    c.Password,
		"tls": map[string]any{
			"enabled":     true,
			"server_name": c.Domain,
			"alpn":        alpn,
		},
	}
	if c.ObfsPassword != "" {
		outbound["obfs"] = map[string]any{"type": "salamander", "password": c.ObfsPassword}
	}
	raw, err := json.MarshalIndent(outbound, "", "  ")
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// ShareLink builds the hysteria2:// share link for a client.
// sni defaults to the panel domain; insecure is never set here — the panel
// certificate is a real ACME certificate, so clients must verify it.
func (c Hysteria2Config) ShareLink(address, remark string) string {
	u := &url.URL{
		Scheme: "hysteria2",
		User:   url.User(c.Password),
		Host:   fmt.Sprintf("%s:%d", address, c.Port),
		RawQuery: url.Values{
			"sni": []string{c.Domain},
		}.Encode(),
	}
	if remark != "" {
		u.Fragment = remark
	}
	return u.String()
}

// Hysteria2FromPreset renders the hysteria2 preset through BuildInbound and
// converts it into a Hysteria2Config backed by the shared panel certificate.
// certFile/keyFile come from 3x-ui's SettingService; a not-ready certificate
// fails here before any link is produced.
func Hysteria2FromPreset(opts BuildOptions, certFile, keyFile string) (Hysteria2Config, *Preset, error) {
	if err := CertPairReady(certFile, keyFile); err != nil {
		return Hysteria2Config{}, nil, err
	}
	_, client, err := BuildInbound("hysteria2", BuildOptions{
		Port: opts.Port, Domain: opts.Domain, Email: opts.Email,
		CertFile: certFile, KeyFile: keyFile, Remark: opts.Remark,
	})
	if err != nil {
		return Hysteria2Config{}, nil, err
	}
	p, _ := GetPreset("hysteria2")
	cfg := Hysteria2Config{
		Port:     opts.Port,
		Password: client.Auth,
		Domain:   opts.Domain,
		CertFile: certFile,
		KeyFile:  keyFile,
	}
	if cfg.Port == 0 {
		cfg.Port = p.PortSuggestion
	}
	if cfg.Domain == "" {
		cfg.Domain = "panel.example.com"
	}
	return cfg, &p, nil
}
