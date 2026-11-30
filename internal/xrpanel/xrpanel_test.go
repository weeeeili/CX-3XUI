package xrpanel

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

// writeSelfSignedCert drops a valid cert/key pair into dir (test helper for
// the cert guard: it proves CertPairReady accepts a loadable pair).
func writeSelfSignedCert(t *testing.T, dir string, notAfter time.Time) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "panel.example.com"},
		DNSNames:     []string{"panel.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func testCfg() RelayConfig {
	return RelayConfig{
		AutoReplace: true,
		Mappings: []RelayMapping{
			{NodeAddress: "96.9.228.8", RelayAddress: "72.249.207.160", Kind: RelayWholeServer, Enabled: true},
			{NodeAddress: "w07.ccwu.cc", RelayAddress: "72.249.207.160", Kind: RelaySinglePort, Enabled: true},
			{NodeAddress: "10.0.0.9", RelayAddress: "72.249.207.160", Kind: RelaySOCKS5, Enabled: false}, // disabled: never rewrites
		},
	}
}

func TestReplaceSubAddressVlessPortUnchanged(t *testing.T) {
	cfg := testCfg()
	link := "vless://258b5a10-a4cd-4799-8995-b4347cabba8f@96.9.228.8:59596?type=xhttp&security=reality#HK-2"
	got, replaced, via := ReplaceSubAddress(link, cfg)
	if !replaced || via != RelayWholeServer {
		t.Fatalf("expected replaced via whole-server, got replaced=%v via=%q (%s)", replaced, via, got)
	}
	if !strings.Contains(got, "@72.249.207.160:59596?") {
		t.Fatalf("port must stay 59596 and address must be the relay: %s", got)
	}
	if strings.Contains(got, "96.9.228.8") {
		t.Fatalf("original address must be gone: %s", got)
	}
}

func TestReplaceSubAddressBatchMultiNode(t *testing.T) {
	cfg := testCfg()
	links := []string{
		"vless://uuid-1@96.9.228.8:59596?type=tcp&security=reality#node-a",
		"trojan://pass@w07.ccwu.cc:443?sni=w07.ccwu.cc#node-b",
		"vless://uuid-3@1.2.3.4:443?type=ws#node-c-unmapped",
	}
	results := ReplaceLinks(links, cfg)
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}
	if !results[0].Replaced || results[0].Via != RelayWholeServer || !strings.Contains(results[0].Link, "72.249.207.160:59596") {
		t.Fatalf("node-a wrong: %+v", results[0])
	}
	if !results[1].Replaced || results[1].Via != RelaySinglePort || !strings.Contains(results[1].Link, "72.249.207.160:443") {
		t.Fatalf("node-b wrong (port must stay 443): %+v", results[1])
	}
	if results[2].Replaced {
		t.Fatalf("unmapped node must stay untouched: %+v", results[2])
	}
}

func TestReplaceSubAddressDisabled(t *testing.T) {
	cfg := testCfg()
	cfg.AutoReplace = false
	link := "vless://uuid-1@96.9.228.8:59596?type=tcp#x"
	got, replaced, _ := ReplaceSubAddress(link, cfg)
	if replaced || got != link {
		t.Fatalf("autoReplace=false must return the link untouched, got %s replaced=%v", got, replaced)
	}
	// Disabled mapping never rewrites either.
	cfg.AutoReplace = true
	got, replaced, _ = ReplaceSubAddress("vless://uuid-1@10.0.0.9:443?type=tcp#x", cfg)
	if replaced {
		t.Fatalf("disabled mapping must not rewrite: %s", got)
	}
}

func TestReplaceSubAddressManualOverrideWins(t *testing.T) {
	cfg := testCfg()
	cfg.DisplayAddressOverride = "203.0.113.5"
	link := "vless://uuid-1@96.9.228.8:59596?type=tcp#x"
	got, replaced, _ := ReplaceSubAddress(link, cfg)
	if !replaced || !strings.Contains(got, "@203.0.113.5:59596") {
		t.Fatalf("manual display address must win: %s", got)
	}
	// Override also applies to nodes with no mapping.
	got, replaced, _ = ReplaceSubAddress("vless://uuid-1@1.2.3.4:443?type=tcp#x", cfg)
	if !replaced || !strings.Contains(got, "@203.0.113.5:443") {
		t.Fatalf("override must apply to unmapped nodes too: %s", got)
	}
}

func TestReplaceSubAddressVmess(t *testing.T) {
	cfg := testCfg()
	obj := map[string]any{"v": "2", "ps": "node", "add": "96.9.228.8", "port": 443, "id": "uuid-1", "net": "ws", "tls": "tls"}
	raw, _ := json.Marshal(obj)
	link := "vmess://" + base64.StdEncoding.EncodeToString(raw)
	got, replaced, _ := ReplaceSubAddress(link, cfg)
	if !replaced {
		t.Fatalf("vmess link must be replaced: %s", got)
	}
	payload, _ := decodeB64(strings.TrimPrefix(got, "vmess://"))
	var out map[string]any
	if err := json.Unmarshal(payload, &out); err != nil {
		t.Fatal(err)
	}
	if out["add"] != "72.249.207.160" {
		t.Fatalf("vmess add must be relay, got %v", out["add"])
	}
	if out["port"] != float64(443) {
		t.Fatalf("vmess port must stay 443, got %v", out["port"])
	}
}

func TestApplyRelayMapping(t *testing.T) {
	nodes := []NodeRef{
		{Address: "96.9.228.8", Port: 59596},
		{Address: "w07.ccwu.cc", Port: 443},
		{Address: "1.2.3.4", Port: 443},
	}
	bindings := []Binding{
		{NodeAddress: "96.9.228.8", RelayAddress: "72.249.207.160", Kind: RelayWholeServer, Enabled: true},
		{NodeAddress: "w07.ccwu.cc", RelayAddress: "72.249.207.160", EntryPort: 32865, Kind: RelaySinglePort, Enabled: true},
	}
	got := ApplyRelayMapping(nodes, bindings)
	if got[0].Address != "72.249.207.160" || got[0].Port != 59596 || !got[0].Replaced || got[0].Via != RelayWholeServer {
		t.Fatalf("whole-server: address swaps, port stays: %+v", got[0])
	}
	if got[1].Address != "72.249.207.160" || got[1].Port != 32865 || got[1].Via != RelaySinglePort {
		t.Fatalf("single-port with EntryPort set must use the relay listen port: %+v", got[1])
	}
	if got[2].Replaced {
		t.Fatalf("unmapped node untouched: %+v", got[2])
	}
}

func TestReplaceSubscriptionBodyBase64AndClashAndSingBox(t *testing.T) {
	cfg := testCfg()
	plain := "vless://uuid-1@96.9.228.8:59596?type=tcp#node-a\nvless://uuid-2@1.2.3.4:443?type=ws#node-b"
	encoded := base64.StdEncoding.EncodeToString([]byte(plain))
	body, results := ReplaceSubscriptionBody(encoded, FormatBase64, cfg)
	if len(results) != 2 || !results[0].Replaced || results[1].Replaced {
		t.Fatalf("base64 body results wrong: %+v", results)
	}
	decoded, _ := decodeB64(body)
	if !strings.Contains(string(decoded), "72.249.207.160:59596") || strings.Contains(string(decoded), "96.9.228.8") {
		t.Fatalf("base64 body wrong: %s", decoded)
	}

	clash := "proxies:\n  - name: node-a\n    type: vless\n    server: 96.9.228.8\n    port: 59596\n"
	clashOut, _ := ReplaceSubscriptionBody(clash, FormatClash, cfg)
	if !strings.Contains(clashOut, "server: 72.249.207.160") || !strings.Contains(clashOut, "port: 59596") {
		t.Fatalf("clash body wrong:\n%s", clashOut)
	}

	sb := `{"outbounds":[{"type":"vless","tag":"node-a","server":"96.9.228.8","server_port":59596},{"type":"vless","tag":"node-b","server":"1.2.3.4","server_port":443}]}`
	sbOut, _ := ReplaceSubscriptionBody(sb, FormatSingBox, cfg)
	var doc map[string]any
	if err := json.Unmarshal([]byte(sbOut), &doc); err != nil {
		t.Fatal(err)
	}
	obs := doc["outbounds"].([]any)
	if obs[0].(map[string]any)["server"] != "72.249.207.160" || obs[0].(map[string]any)["server_port"] != float64(59596) {
		t.Fatalf("sing-box body wrong: %s", sbOut)
	}
	if obs[1].(map[string]any)["server"] != "1.2.3.4" {
		t.Fatalf("sing-box unmapped outbound must stay: %s", sbOut)
	}
}

func TestPresetsAllSeven(t *testing.T) {
	presets := ListPresets()
	if len(presets) != 7 {
		t.Fatalf("expected 7 presets, got %d", len(presets))
	}
	want := map[string]model.Protocol{
		"vless-reality-vision": model.VLESS,
		"vless-ws-tls":         model.VLESS,
		"vless-xhttp-reality":  model.VLESS,
		"vmess-ws-tls":         model.VMESS,
		"trojan-tls":           model.Trojan,
		"shadowsocks-2022":     model.Shadowsocks,
		"hysteria2":            model.Hysteria,
	}
	for _, p := range presets {
		if want[p.ID] != p.Protocol {
			t.Fatalf("preset %s: protocol %v, want %v", p.ID, p.Protocol, want[p.ID])
		}
		in, client, err := BuildInbound(p.ID, BuildOptions{Domain: "panel.example.com", Email: "a@example.com"})
		if err != nil {
			t.Fatalf("preset %s BuildInbound failed: %v", p.ID, err)
		}
		if in.Port == 0 || in.Settings == "" || in.StreamSettings == "" {
			t.Fatalf("preset %s produced an incomplete inbound: %+v", p.ID, in)
		}
		if client.ID == "" {
			t.Fatalf("preset %s produced a client without UUID", p.ID)
		}
		if p.ID == "hysteria2" && p.Core != CoreSingBox {
			t.Fatalf("hysteria2 must run on sing-box, got %s", p.Core)
		}
		if p.ID != "hysteria2" && p.Core != CoreXray {
			t.Fatalf("preset %s must run on xray, got %s", p.ID, p.Core)
		}
	}
	// Two builds of the same preset must not reuse credentials.
	_, c1, _ := BuildInbound("vless-reality-vision", BuildOptions{Domain: "panel.example.com"})
	_, c2, _ := BuildInbound("vless-reality-vision", BuildOptions{Domain: "panel.example.com"})
	if c1.ID == c2.ID {
		t.Fatalf("UUIDs must be unique per build")
	}
	if _, err := GetPreset("no-such-preset"); err == nil {
		t.Fatalf("unknown preset must error")
	}
}

func TestHysteria2ConfigBlockedWithoutCert(t *testing.T) {
	// No cert paths at all: blocked with an explicit error.
	cfg := Hysteria2Config{Port: 443, Password: "secret", Domain: "panel.example.com"}
	if err := cfg.Validate("", ""); err == nil {
		t.Fatalf("hysteria2 must be blocked while the panel cert is not ready")
	}
	if err := RequireCertForPreset("hysteria2", "", ""); err == nil {
		t.Fatalf("RequireCertForPreset must block hysteria2 without a cert")
	}
	if err := RequireCertForPreset("vless-reality-vision", "", ""); err != nil {
		t.Fatalf("reality preset must not need a cert: %v", err)
	}
	if _, _, err := Hysteria2FromPreset(BuildOptions{Domain: "panel.example.com"}, "", ""); err == nil {
		t.Fatalf("Hysteria2FromPreset must fail without a cert")
	}
	// Nonexistent files: also blocked.
	if err := CertPairReady("/nonexistent/fullchain.pem", "/nonexistent/privkey.pem"); err == nil {
		t.Fatalf("CertPairReady must fail for missing files")
	}
}

func TestCertGuardReadyWithSelfSignedPair(t *testing.T) {
	dir := t.TempDir()
	writeSelfSignedCert(t, dir, time.Now().Add(90*24*time.Hour))
	certFile := filepath.Join(dir, "fullchain.pem")
	keyFile := filepath.Join(dir, "privkey.pem")
	if err := CertPairReady(certFile, keyFile); err != nil {
		t.Fatalf("self-signed pair must count as ready: %v", err)
	}
	if err := RequireCertForPreset("vless-ws-tls", certFile, keyFile); err != nil {
		t.Fatalf("TLS preset must pass with a ready cert: %v", err)
	}
	cfg := Hysteria2Config{Port: 443, Password: "secret", Domain: "panel.example.com", CertFile: certFile, KeyFile: keyFile}
	if err := cfg.Validate(certFile, keyFile); err != nil {
		t.Fatalf("hysteria2 must validate with a ready cert: %v", err)
	}
	inbound, err := cfg.SingBoxInbound()
	if err != nil || !strings.Contains(inbound, `"type": "hysteria2"`) || !strings.Contains(inbound, certFile) {
		t.Fatalf("sing-box inbound wrong: %s err=%v", inbound, err)
	}
	link := cfg.ShareLink("72.249.207.160", "HK-2")
	if !strings.HasPrefix(link, "hysteria2://") || !strings.Contains(link, "sni=panel.example.com") {
		t.Fatalf("hysteria2 link wrong: %s", link)
	}
	// Mismatched pair (cert file as key) must not count as ready.
	if err := CertPairReady(certFile, certFile); err == nil {
		t.Fatalf("a cert file used as its own key must fail the pair check")
	}
}
