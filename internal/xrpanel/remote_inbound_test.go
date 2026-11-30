package xrpanel

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// --- Task 3: preset ports are random, never the old hardcoded 443 ---

func TestPresetPortsAreRandom(t *testing.T) {
	for _, p := range ListPresets() {
		if !p.RandomPort {
			t.Fatalf("preset %s must be RandomPort (was suggesting %d)", p.ID, p.PortSuggestion)
		}
		if p.PortSuggestion == 443 {
			// 443 stays only as documentation; it must never be handed out.
			continue
		}
	}
}

func TestRandomPortForPresetAvoidsUsed(t *testing.T) {
	avoid := map[int]bool{443: true, 8388: true}
	for _, p := range ListPresets() {
		port, err := RandomPortForPreset(p.ID, avoid)
		if err != nil {
			t.Fatalf("preset %s: %v", p.ID, err)
		}
		if port < MinRelayPort || port > MaxRelayPort {
			t.Fatalf("preset %s: random port %d outside 20000-39999", p.ID, port)
		}
		if port == 443 || port == 8388 {
			t.Fatalf("preset %s: random port must not be a suggestion: %d", p.ID, port)
		}
	}
}

func TestBuildInboundPresetPortRandomAndExplicitWins(t *testing.T) {
	avoid := map[int]bool{20000: true, 20001: true}
	ib, _, err := BuildInbound("vless-reality-vision", BuildOptions{Avoid: avoid})
	if err != nil {
		t.Fatal(err)
	}
	if ib.Port < MinRelayPort || ib.Port > MaxRelayPort {
		t.Fatalf("random preset port %d outside 20000-39999", ib.Port)
	}
	if avoid[ib.Port] {
		t.Fatalf("random preset port %d was in the avoid set", ib.Port)
	}
	ib2, _, err := BuildInbound("vless-reality-vision", BuildOptions{Port: 34443})
	if err != nil {
		t.Fatal(err)
	}
	if ib2.Port != 34443 {
		t.Fatalf("explicit port must win, got %d", ib2.Port)
	}
}

// --- Task 2: single-port mappings only match their service port ---

func TestReplaceSubAddressSinglePortTargetPort(t *testing.T) {
	cfg := RelayConfig{
		AutoReplace: true,
		Mappings: []RelayMapping{
			{NodeAddress: "96.9.228.8", RelayAddress: "72.249.207.160", EntryPort: 32865, TargetPort: 59596, Kind: RelaySinglePort, Enabled: true},
		},
	}
	// Same host, the rule's service port: rewritten, port becomes the listen port.
	got, replaced, via := ReplaceSubAddress("vless://uuid@96.9.228.8:59596?type=xhttp#HK-2", cfg)
	if !replaced || via != RelaySinglePort || !strings.Contains(got, "@72.249.207.160:32865") {
		t.Fatalf("service port must be rewritten to listen port: %s", got)
	}
	// Same host, a different service port: untouched — one rule must not
	// claim another service on the same landing server.
	got, replaced, _ = ReplaceSubAddress("vless://uuid@96.9.228.8:443?type=tcp#other", cfg)
	if replaced || strings.Contains(got, "72.249.207.160") {
		t.Fatalf("other port must be untouched: %s", got)
	}
}

func TestReplaceClashBodySinglePortOnlyItsEntry(t *testing.T) {
	cfg := RelayConfig{
		AutoReplace: true,
		Mappings: []RelayMapping{
			{NodeAddress: "96.9.228.8", RelayAddress: "72.249.207.160", EntryPort: 32865, TargetPort: 59596, Kind: RelaySinglePort, Enabled: true},
		},
	}
	body := "proxies:\n" +
		"  - name: HK-2\n    type: vless\n    server: 96.9.228.8\n    port: 59596\n" +
		"  - name: other\n    type: vless\n    server: 96.9.228.8\n    port: 443\n"
	out, _ := ReplaceSubscriptionBody(body, FormatClash, cfg)
	if !strings.Contains(out, "server: 72.249.207.160") || !strings.Contains(out, "port: 32865") {
		t.Fatalf("HK-2 entry must be rewritten to relay + listen port:\n%s", out)
	}
	if strings.Count(out, "server: 96.9.228.8") != 1 {
		t.Fatalf("the 443 entry must keep the landing address:\n%s", out)
	}
	if strings.Count(out, "port: 443") != 1 {
		t.Fatalf("the 443 entry must keep port 443:\n%s", out)
	}
}

// --- Task 2: LoadRelayConfig only uses deployed rows ---

func testRelayDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(AllModels()...); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

func TestLoadRelayConfigOnlyDeployed(t *testing.T) {
	db := testRelayDB(t)
	relay := XRServer{Name: "zoro", Address: "72.249.207.160", SSHPort: 11809}
	landing := XRServer{Name: "greencloud", Address: "96.9.228.8", SSHPort: 22}
	if err := db.Create(&relay).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&landing).Error; err != nil {
		t.Fatal(err)
	}
	db.Create(&XRRelayBinding{RelayID: relay.Id, LandingID: landing.Id, Status: StatusDeployed})
	db.Create(&XRRelayRule{RelayID: relay.Id, LandingID: landing.Id, ListenPort: 32865, TargetPort: 59596, Status: StatusDeployed, Enabled: true})
	db.Create(&XRRelayRule{RelayID: relay.Id, LandingID: landing.Id, ListenPort: 29999, TargetPort: 443, Status: StatusPending, Enabled: true})

	cfg := LoadRelayConfig(db)
	if !cfg.AutoReplace {
		t.Fatal("default must be auto-replace on")
	}
	if len(cfg.Mappings) != 2 {
		t.Fatalf("want 2 mappings (binding + deployed rule), got %+v", cfg.Mappings)
	}
	byKind := map[RelayKind]RelayMapping{}
	for _, m := range cfg.Mappings {
		byKind[m.Kind] = m
	}
	if m := byKind[RelayWholeServer]; m.RelayAddress != "72.249.207.160" || m.NodeAddress != "96.9.228.8" || m.EntryPort != 0 {
		t.Fatalf("whole-server mapping wrong: %+v", m)
	}
	if m := byKind[RelaySinglePort]; m.EntryPort != 32865 || m.TargetPort != 59596 {
		t.Fatalf("single-port mapping wrong: %+v", m)
	}

	// Stored AutoReplace=false disables everything.
	db.Create(&XRRelayConfig{Id: 1, AutoReplace: false})
	cfg = LoadRelayConfig(db)
	if cfg.AutoReplace || len(cfg.Mappings) != 0 {
		t.Fatalf("AutoReplace=false must disable replacement: %+v", cfg)
	}
}

// --- Task 1: remote inbound config generation ---

func TestBuildRemoteInboundConfigXray(t *testing.T) {
	ib := &model.Inbound{
		Id: 7, Remark: "HK-2", Port: 59596, Protocol: model.VLESS, Tag: "in-59596-xhttp",
		Settings:       `{"clients":[{"id":"d1ec41fd-2d6a-402c-965f-545414215995","email":"hk@example.com"}],"decryption":"none"}`,
		StreamSettings: `{"network":"xhttp","security":"reality","xhttpSettings":{"path":"/x","mode":"auto"}}`,
	}
	raw, core, certs, err := BuildRemoteInboundConfig(ib)
	if err != nil {
		t.Fatal(err)
	}
	if core != CoreXray {
		t.Fatalf("want xray core, got %s", core)
	}
	if len(certs) != 0 {
		t.Fatalf("no certs expected, got %d", len(certs))
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("config is not valid JSON: %v", err)
	}
	inbounds, _ := cfg["inbounds"].([]any)
	if len(inbounds) != 1 {
		t.Fatalf("want 1 inbound, got %d", len(inbounds))
	}
	entry := inbounds[0].(map[string]any)
	if entry["listen"] != "0.0.0.0" {
		t.Fatalf("listen must be forced to 0.0.0.0, got %v", entry["listen"])
	}
	if entry["port"] != float64(59596) {
		t.Fatalf("port must stay 59596, got %v", entry["port"])
	}
}

func TestBuildRemoteInboundConfigTLSCertCopied(t *testing.T) {
	dir := t.TempDir()
	certPEM := []byte("-----BEGIN CERTIFICATE-----\nFAKECERT\n-----END CERTIFICATE-----\n")
	keyPEM := []byte("-----BEGIN PRIVATE KEY-----\nFAKEKEY\n-----END PRIVATE KEY-----\n")
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	ib := &model.Inbound{
		Id: 8, Remark: "TLS", Port: 24443, Protocol: model.VLESS, Tag: "in-24443",
		Settings:       `{"clients":[{"id":"uuid-1","email":"a@example.com"}],"decryption":"none"}`,
		StreamSettings: `{"network":"ws","security":"tls","tlsSettings":{"serverName":"zroo.ccwu.cc","certificates":[{"certificateFile":"` + certPath + `","keyFile":"` + keyPath + `"}]}}`,
	}
	raw, core, certs, err := BuildRemoteInboundConfig(ib)
	if err != nil {
		t.Fatal(err)
	}
	if core != CoreXray || len(certs) != 2 {
		t.Fatalf("want xray + 2 cert files, got core=%s certs=%d", core, len(certs))
	}
	for _, c := range certs {
		decoded, err := base64.StdEncoding.DecodeString(c.B64)
		if err != nil {
			t.Fatal(err)
		}
		if string(decoded) != string(certPEM) && string(decoded) != string(keyPEM) {
			t.Fatalf("cert content must round-trip, got %q", decoded)
		}
		if !strings.HasPrefix(c.RemotePath, "/etc/xrpanel/certs/") {
			t.Fatalf("remote cert path must be under /etc/xrpanel/certs/, got %s", c.RemotePath)
		}
	}
	if strings.Contains(raw, certPath) || strings.Contains(raw, keyPath) {
		t.Fatal("config must point at the remote cert copies, not the panel-host paths")
	}
	if !strings.Contains(raw, "/etc/xrpanel/certs/inbound-8-0.crt") {
		t.Fatalf("config must reference the remote cert copy:\n%s", raw)
	}
}

func TestBuildRemoteInboundConfigHysteriaSingBox(t *testing.T) {
	dir := t.TempDir()
	writeSelfSignedCert(t, dir, time.Now().Add(24*time.Hour))
	ib := &model.Inbound{
		Id: 9, Remark: "HY2", Port: 24444, Protocol: model.Hysteria, Tag: "in-24444",
		Settings:       `{"version":2,"password":"secret-pass"}`,
		StreamSettings: `{"network":"udp","security":"tls","tlsSettings":{"serverName":"zroo.ccwu.cc","certificates":[{"certificateFile":"` + filepath.Join(dir, "fullchain.pem") + `","keyFile":"` + filepath.Join(dir, "privkey.pem") + `"}]}}`,
	}
	raw, core, _, err := BuildRemoteInboundConfig(ib)
	if err != nil {
		t.Fatal(err)
	}
	if core != CoreSingBox {
		t.Fatalf("hysteria must use sing-box core, got %s", core)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("sing-box config is not valid JSON: %v", err)
	}
	inbounds, _ := cfg["inbounds"].([]any)
	entry := inbounds[0].(map[string]any)
	if entry["type"] != "hysteria2" {
		t.Fatalf("sing-box inbound type must be hysteria2, got %v", entry["type"])
	}
}

func TestRemoteInboundDeployScriptIdempotent(t *testing.T) {
	ib := &model.Inbound{Id: 7, Remark: "HK-2", Port: 59596, Protocol: model.VLESS}
	script := remoteInboundDeployScript(ib, CoreXray, `{"inbounds":[]}`, nil)
	for _, want := range []string{
		"xrpanel-inbound-7.service", "systemctl restart",
		"systemctl is-active --quiet", "REMOTE_INBOUND_ACTIVE",
		"/usr/local/x-ui/bin/xray",
		// 3x-ui actually installs xray-linux-amd64 (greencloud 2026-11-27):
		// the script must look for that name, not only "xray".
		"xray-linux-amd64",
		// systemd ExecStart must be the resolved $BIN, never a
		// shell $(...) substitution (203/EXEC on greencloud 2026-11-27).
		"ExecStart=$BIN",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("deploy script must contain %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "ExecStart=$(command") {
		t.Fatalf("deploy script must not put a shell substitution in ExecStart (systemd gives 203/EXEC):\n%s", script)
	}
	cancel := remoteInboundCancelScript(7, 59596)
	if !strings.Contains(cancel, "xrpanel-inbound-7.service") || !strings.Contains(cancel, "REMOTE_INBOUND_REMOVED") {
		t.Fatalf("cancel script incomplete:\n%s", cancel)
	}
}

// ReplaceSubscriptionBody must preserve a trailing newline: subscription
// bodies are line lists and callers rely on the body ending with one
// (regression: the Incy routing line test in internal/sub).
func TestReplaceSubscriptionBodyKeepsTrailingNewline(t *testing.T) {
	cfg := RelayConfig{AutoReplace: true, Mappings: []RelayMapping{
		{NodeAddress: "96.9.228.8", RelayAddress: "72.249.207.160", Kind: RelayWholeServer, Enabled: true},
	}}
	plain := "vless://uuid@96.9.228.8:59596#node\nincy://routing/onadd/AbC+/=\n"
	out, _ := ReplaceSubscriptionBody(plain, FormatBase64, cfg)
	if !strings.HasSuffix(out, "incy://routing/onadd/AbC+/=\n") {
		t.Fatalf("plain body must keep trailing newline and the non-link line:\n%q", out)
	}
	if !strings.Contains(out, "@72.249.207.160:59596") {
		t.Fatalf("link must still be rewritten:\n%q", out)
	}
	clash := "proxies:\n  - name: HK-2\n    type: vless\n    server: 96.9.228.8\n    port: 59596\n"
	out, _ = ReplaceSubscriptionBody(clash, FormatClash, cfg)
	if !strings.HasSuffix(out, "\n") {
		t.Fatalf("clash body must keep trailing newline:\n%q", out)
	}
}
