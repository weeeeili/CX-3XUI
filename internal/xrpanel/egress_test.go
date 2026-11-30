package xrpanel

import (
	"context"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/gorm"
)

// Centralized-Xray egress: a deployed egress is one socks outbound
// (xr-egress-<serverId>, dialing the tunnel address 10.99.0.2) plus
// one routing rule per inbound that exits through it (inboundTag ->
// the outbound). Per-client SOCKS5 rules (xr-socks5-*) always precede
// egress rules.

func egressTestSetup(t *testing.T) (*Service, XRServer, XRServer) {
	t.Helper()
	db := testServiceDB(t)
	svc := NewService(db)
	// The relay must be the panel host for the binding lookup:
	// 127.0.0.1 is local by definition.
	relay := testServerWithCreds(t, db, "zoro", "127.0.0.1", 11809)
	landing := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
	return svc, relay, landing
}

func egressTestAdd(t *testing.T, svc *Service, serverID int) *XREgress {
	t.Helper()
	row, err := svc.AddEgress(&EgressInput{ServerId: serverID, SocksPort: 1080, Username: "egress", Password: "secret-1"})
	if err != nil {
		t.Fatalf("AddEgress: %v", err)
	}
	return row
}

func egressTestDeploy(t *testing.T, svc *Service, eg *XREgress) {
	t.Helper()
	if err := svc.DB.Model(&XREgress{}).Where("id = ?", eg.Id).Update("status", StatusDeployed).Error; err != nil {
		t.Fatalf("mark egress deployed: %v", err)
	}
}

func egressTestInbound(t *testing.T, db *gorm.DB, id, port, egressServerID int) {
	t.Helper()
	row := model.Inbound{Id: id, Remark: "hk", Port: port, Protocol: model.VMESS, Tag: "in-test-" + itoa(id), Settings: `{"clients":[]}`, Enable: true, XREgressServerID: egressServerID}
	if err := db.Create(&row).Error; err != nil {
		t.Fatalf("create inbound %d: %v", id, err)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func egressTestCfg() *xray.Config {
	return &xray.Config{
		OutboundConfigs: json_util.RawMessage(`[{"tag":"direct","protocol":"freedom"}]`),
		RouterConfig:    json_util.RawMessage(`{"rules":[{"type":"field","outboundTag":"direct"}]}`),
	}
}

func TestInjectInboundEgressAddsOutboundAndRule(t *testing.T) {
	svc, _, landing := egressTestSetup(t)
	eg := egressTestAdd(t, svc, landing.Id)
	egressTestDeploy(t, svc, eg)
	egressTestInbound(t, svc.DB, 2, 21858, landing.Id)

	cfg := egressTestCfg()
	InjectInboundEgress(cfg, svc.DB)

	outbounds := socks5EgressOutbounds(t, cfg)
	tag := EgressOutboundTag(landing.Id)
	ob, ok := findOutbound(outbounds, tag)
	if !ok {
		t.Fatalf("outbound %q missing in %+v", tag, outbounds)
	}
	if ob["protocol"] != "socks" {
		t.Fatalf("outbound protocol = %v, want socks", ob["protocol"])
	}
	settings, _ := ob["settings"].(map[string]any)
	servers, _ := settings["servers"].([]any)
	if len(servers) != 1 {
		t.Fatalf("outbound servers = %+v, want exactly one", servers)
	}
	srv, _ := servers[0].(map[string]any)
	if srv["address"] != "10.99.0.2" {
		t.Fatalf("outbound dials %v, want the tunnel address 10.99.0.2", srv["address"])
	}
	if srv["port"] != float64(1080) {
		t.Fatalf("outbound port = %v, want 1080", srv["port"])
	}

	rules := socks5EgressRules(t, cfg)
	rule, ok := findRule(rules, tag)
	if !ok {
		t.Fatalf("routing rule for %q missing in %+v", tag, rules)
	}
	inboundTags, _ := rule["inboundTag"].([]any)
	if len(inboundTags) != 1 || inboundTags[0] != "in-test-2" {
		t.Fatalf("rule inboundTag = %v, want [in-test-2]", inboundTags)
	}
	if _, hasUser := rule["user"]; hasUser {
		t.Fatalf("egress rule must not carry a user match (it is per-inbound, not per-client): %+v", rule)
	}
	// The egress rule must win over the template catch-all.
	first, _ := rules[0].(map[string]any)
	if len(rules) < 2 || first["outboundTag"] != tag {
		t.Fatalf("egress rule must come before the template rules: %+v", rules)
	}
}

func TestInjectInboundEgressSharesOutboundAcrossInbounds(t *testing.T) {
	svc, _, landing := egressTestSetup(t)
	eg := egressTestAdd(t, svc, landing.Id)
	egressTestDeploy(t, svc, eg)
	egressTestInbound(t, svc.DB, 2, 21858, landing.Id)
	egressTestInbound(t, svc.DB, 7, 25235, landing.Id)

	cfg := egressTestCfg()
	InjectInboundEgress(cfg, svc.DB)

	outbounds := socks5EgressOutbounds(t, cfg)
	tag := EgressOutboundTag(landing.Id)
	count := 0
	for _, o := range outbounds {
		if m, ok := o.(map[string]any); ok && m["tag"] == tag {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("two inbounds on one egress must share exactly one outbound, got %d in %+v", count, outbounds)
	}
	rules := socks5EgressRules(t, cfg)
	n := 0
	for _, r := range rules {
		if m, ok := r.(map[string]any); ok && m["outboundTag"] == tag {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("want one rule per inbound (2), got %d in %+v", n, rules)
	}
}

func TestInjectInboundEgressIdempotent(t *testing.T) {
	svc, _, landing := egressTestSetup(t)
	eg := egressTestAdd(t, svc, landing.Id)
	egressTestDeploy(t, svc, eg)
	egressTestInbound(t, svc.DB, 2, 21858, landing.Id)

	cfg := egressTestCfg()
	InjectInboundEgress(cfg, svc.DB)
	InjectInboundEgress(cfg, svc.DB)

	outbounds := socks5EgressOutbounds(t, cfg)
	tag := EgressOutboundTag(landing.Id)
	count := 0
	for _, o := range outbounds {
		if m, ok := o.(map[string]any); ok && m["tag"] == tag {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("rebuilding twice must not duplicate the outbound, got %d", count)
	}
	rules := socks5EgressRules(t, cfg)
	n := 0
	for _, r := range rules {
		if m, ok := r.(map[string]any); ok && m["outboundTag"] == tag {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("rebuilding twice must not duplicate the rule, got %d", n)
	}
}

func TestInjectInboundEgressAfterSocks5Rules(t *testing.T) {
	svc, relay, landing := egressTestSetup(t)
	// A deployed per-client SOCKS5 relay on the local relay.
	clientID := testClient(t, svc.DB, "tw-1@example.com", "04be0023-a54f-41ed-a0fd-282ac37f233a")
	testInboundRow(t, svc.DB, 4, 58542, model.VMESS, `{"clients":[]}`)
	if err := svc.DB.Create(&model.ClientInbound{ClientId: clientID, InboundId: 4}).Error; err != nil {
		t.Fatalf("link client to inbound: %v", err)
	}
	socksRow, err := svc.AddSocks5(&Socks5Input{
		RelayID: relay.Id, ClientID: clientID, InboundID: 4,
		SocksIP: "202.160.95.100", SocksPort: 443, Username: "u1", Password: "p1",
	})
	if err != nil {
		t.Fatalf("AddSocks5: %v", err)
	}
	if err := svc.DB.Model(&XRSocks5Relay{}).Where("id = ?", socksRow.Id).Update("status", StatusDeployed).Error; err != nil {
		t.Fatalf("mark socks5 deployed: %v", err)
	}
	// And an egress inbound.
	eg := egressTestAdd(t, svc, landing.Id)
	egressTestDeploy(t, svc, eg)
	egressTestInbound(t, svc.DB, 2, 21858, landing.Id)

	cfg := egressTestCfg()
	InjectSocks5Egress(cfg, svc.DB)
	InjectInboundEgress(cfg, svc.DB)

	rules := socks5EgressRules(t, cfg)
	if len(rules) < 3 {
		t.Fatalf("want socks5 rule + egress rule + template rule, got %+v", rules)
	}
	first, _ := rules[0].(map[string]any)
	second, _ := rules[1].(map[string]any)
	if first["outboundTag"] != Socks5OutboundTag(socksRow.Id) {
		t.Fatalf("first rule must be the per-client SOCKS5 rule, got %+v", rules)
	}
	if second["outboundTag"] != EgressOutboundTag(landing.Id) {
		t.Fatalf("second rule must be the per-inbound egress rule, got %+v", rules)
	}
}

func TestInjectInboundEgressSkipsUndeployed(t *testing.T) {
	svc, _, landing := egressTestSetup(t)
	eg := egressTestAdd(t, svc, landing.Id) // stays pending
	_ = eg
	egressTestInbound(t, svc.DB, 2, 21858, landing.Id)

	cfg := egressTestCfg()
	InjectInboundEgress(cfg, svc.DB)

	outbounds := socks5EgressOutbounds(t, cfg)
	if _, ok := findOutbound(outbounds, EgressOutboundTag(landing.Id)); ok {
		t.Fatalf("a pending egress must not inject an outbound")
	}
}

func TestInjectInboundEgressSkipsServerWithoutEgress(t *testing.T) {
	svc, _, landing := egressTestSetup(t)
	// No egress row at all for the landing; the inbound points at it.
	egressTestInbound(t, svc.DB, 2, 21858, landing.Id)

	cfg := egressTestCfg()
	InjectInboundEgress(cfg, svc.DB)

	rules := socks5EgressRules(t, cfg)
	if _, ok := findRule(rules, EgressOutboundTag(landing.Id)); ok {
		t.Fatalf("an inbound pointing at a server with no egress must not inject a rule (traffic exits directly)")
	}
}

func TestInjectInboundEgressSkipsDisabledInbound(t *testing.T) {
	svc, _, landing := egressTestSetup(t)
	eg := egressTestAdd(t, svc, landing.Id)
	egressTestDeploy(t, svc, eg)
	row := model.Inbound{Id: 2, Remark: "hk", Port: 21858, Protocol: model.VMESS, Tag: "in-test-2", Settings: `{"clients":[]}`, Enable: false, XREgressServerID: landing.Id}
	if err := svc.DB.Create(&row).Error; err != nil {
		t.Fatalf("create disabled inbound: %v", err)
	}

	cfg := egressTestCfg()
	InjectInboundEgress(cfg, svc.DB)

	rules := socks5EgressRules(t, cfg)
	if _, ok := findRule(rules, EgressOutboundTag(landing.Id)); ok {
		t.Fatalf("a disabled inbound must not inject a rule")
	}
}

func TestInjectInboundEgressSurvivesMissingTable(t *testing.T) {
	db := testDBOnly(t)
	cfg := egressTestCfg()
	InjectInboundEgress(cfg, db) // must not panic, config unchanged
	if len(socks5EgressOutbounds(t, cfg)) != 1 {
		t.Fatalf("missing xr_egresses table must leave the config untouched")
	}
}

// --- deploy scripts ---

func TestRelayWGScriptTunnelModeHasNoDNAT(t *testing.T) {
	b := &XRRelayBinding{WGPort: 51820, Mode: BindingModeTunnel}
	tp, err := TunnelParamsForIndex(0)
	if err != nil {
		t.Fatal(err)
	}
	script := relayWGScript(b, "relay-priv", "landing-pub", []int{3500, 11809}, b.EffectiveMode(), tp, false)
	if strings.Contains(script, "DNAT --to-destination") {
		t.Fatalf("tunnel-mode relay script must not DNAT:\n%s", script)
	}
	if strings.Contains(script, "MASQUERADE") && strings.Contains(script, "PostUp = iptables -t nat -A POSTROUTING") {
		t.Fatalf("tunnel-mode relay script must not add a MASQUERADE PostUp:\n%s", script)
	}
	if strings.Contains(script, "PostUp = iptables -t nat -N XR-RELAY") {
		t.Fatalf("tunnel-mode relay script must not create the XR-RELAY chain:\n%s", script)
	}
	for _, marker := range []string{"TUNNEL_DNAT_ABSENT", "TUNNEL_MASQ_ABSENT", "TUNNEL_WG_OK", "RELAY_WG_UP"} {
		if !strings.Contains(script, marker) {
			t.Fatalf("tunnel-mode relay script must print %s:\n%s", marker, script)
		}
	}
}

func TestRelayWGScriptWholeModeKeepsDNAT(t *testing.T) {
	b := &XRRelayBinding{WGPort: 51820, Mode: BindingModeWhole}
	tp, err := TunnelParamsForIndex(0)
	if err != nil {
		t.Fatal(err)
	}
	script := relayWGScript(b, "relay-priv", "landing-pub", []int{3500}, b.EffectiveMode(), tp, false)
	if !strings.Contains(script, "DNAT --to-destination 10.99.0.2") {
		t.Fatalf("whole-mode relay script must DNAT to the landing:\n%s", script)
	}
	if !strings.Contains(script, "MASQUERADE") {
		t.Fatalf("whole-mode relay script must MASQUERADE:\n%s", script)
	}
	if strings.Contains(script, "TUNNEL_DNAT_ABSENT") {
		t.Fatalf("whole-mode relay script must not print tunnel markers:\n%s", script)
	}
}

func TestLandingWGScriptTunnelModeHasNoTable200(t *testing.T) {
	b := &XRRelayBinding{WGPort: 51820, Mode: BindingModeTunnel}
	relay := &XRServer{Address: "72.249.207.160"}
	tp, err := TunnelParamsForIndex(0)
	if err != nil {
		t.Fatal(err)
	}
	script := landingWGScript(b, relay, "landing-priv", "relay-pub", b.EffectiveMode(), tp)
	if strings.Contains(script, "PostUp = ip rule add from") {
		t.Fatalf("tunnel-mode landing script must not add table-200 rules:\n%s", script)
	}
	if strings.Contains(script, "PostUp = ip route add default via") {
		t.Fatalf("tunnel-mode landing script must not redirect the default route:\n%s", script)
	}
	if !strings.Contains(script, "TUNNEL_ROUTE_RESTORED") {
		t.Fatalf("tunnel-mode landing script must print TUNNEL_ROUTE_RESTORED:\n%s", script)
	}
	if !strings.Contains(script, "LANDING_WG_UP") {
		t.Fatalf("tunnel-mode landing script must still print LANDING_WG_UP:\n%s", script)
	}
}

func TestLandingWGScriptWholeModeKeepsTable200(t *testing.T) {
	b := &XRRelayBinding{WGPort: 51820, Mode: BindingModeWhole}
	relay := &XRServer{Address: "72.249.207.160"}
	tp, err := TunnelParamsForIndex(0)
	if err != nil {
		t.Fatal(err)
	}
	script := landingWGScript(b, relay, "landing-priv", "relay-pub", b.EffectiveMode(), tp)
	if !strings.Contains(script, "PostUp = ip rule add from 10.99.0.2 table 200") {
		t.Fatalf("whole-mode landing script must add table-200 rules:\n%s", script)
	}
	if strings.Contains(script, "TUNNEL_ROUTE_RESTORED") {
		t.Fatalf("whole-mode landing script must not print tunnel markers:\n%s", script)
	}
}

func TestEgressDeployScriptBindsTunnelAddress(t *testing.T) {
	eg := &XREgress{Id: 7, ServerId: 2, SocksPort: 1080, Username: "egress"}
	tp, err := TunnelParamsForIndex(0)
	if err != nil {
		t.Fatal(err)
	}
	script := egressDeployScript(eg, "secret-1", "10.99.0.2", tp)
	if !strings.Contains(script, "socks5://egress:secret-1@10.99.0.2:1080") {
		t.Fatalf("egress deploy must bind the tunnel address with auth:\n%s", script)
	}
	if !strings.Contains(script, "install_gost") {
		t.Fatalf("egress deploy must install gost:\n%s", script)
	}
	if !strings.Contains(script, "systemctl restart xrpanel-egress-7") {
		t.Fatalf("egress deploy must restart (not just enable) the unit:\n%s", script)
	}
	if !strings.Contains(script, "EGRESS_ACTIVE") {
		t.Fatalf("egress deploy must print EGRESS_ACTIVE:\n%s", script)
	}
}

func TestEgressCancelScript(t *testing.T) {
	eg := &XREgress{Id: 7, ServerId: 2}
	script := egressCancelScript(eg)
	if !strings.Contains(script, "systemctl disable --now xrpanel-egress-7") {
		t.Fatalf("egress cancel must stop + disable the unit:\n%s", script)
	}
	if !strings.Contains(script, "rm -f /etc/systemd/system/xrpanel-egress-7.service") {
		t.Fatalf("egress cancel must remove the unit file:\n%s", script)
	}
	if !strings.Contains(script, "EGRESS_REMOVED") {
		t.Fatalf("egress cancel must print EGRESS_REMOVED:\n%s", script)
	}
}

func TestEgressProbeScript(t *testing.T) {
	eg := &XREgress{Id: 7, ServerId: 2, SocksPort: 1080, Username: "egress"}
	script := egressProbeScript(eg, "secret-1", "10.99.0.2")
	if !strings.Contains(script, "10.99.0.2") || !strings.Contains(script, "1080") {
		t.Fatalf("egress probe must target the tunnel address and port:\n%s", script)
	}
	if !strings.Contains(script, "SOCKS5_TEST_OK") {
		t.Fatalf("egress probe must print SOCKS5_TEST_OK on success:\n%s", script)
	}
	if !strings.Contains(script, "from the panel host through the tunnel") {
		t.Fatalf("egress probe error wording must say where it probed from:\n%s", script)
	}
	// The probe script already prefixes "is reachable but ", so the
	// hint must not repeat it — the 2026-11-29 zoro-row test printed
	// "is reachable but it is reachable but did not answer...".
	if !strings.Contains(script, "is reachable but did not answer a SOCKS5 handshake") {
		t.Fatalf("egress probe handshake error must read as one 'reachable':\n%s", script)
	}
	if strings.Contains(script, "is reachable but it is reachable") {
		t.Fatalf("egress probe handshake error repeats 'reachable':\n%s", script)
	}
}

// --- service methods ---

func TestAddEgressDefaults(t *testing.T) {
	svc, _, landing := egressTestSetup(t)
	row, err := svc.AddEgress(&EgressInput{ServerId: landing.Id})
	if err != nil {
		t.Fatalf("AddEgress: %v", err)
	}
	if row.SocksPort != DefaultEgressSocksPort {
		t.Fatalf("default socks port = %d, want %d", row.SocksPort, DefaultEgressSocksPort)
	}
	if row.Username != DefaultEgressUsername {
		t.Fatalf("default username = %q, want %q", row.Username, DefaultEgressUsername)
	}
	if row.PasswordEncrypted == "" {
		t.Fatalf("a password must be generated when none is given")
	}
	if pw, err := DecryptSecret(row.PasswordEncrypted); err != nil || pw == "" {
		t.Fatalf("generated password must decrypt: %v", err)
	}
	if row.Status != StatusPending {
		t.Fatalf("new egress must be pending, got %q", row.Status)
	}
	// One egress per server.
	if _, err := svc.AddEgress(&EgressInput{ServerId: landing.Id}); err == nil {
		t.Fatalf("a second egress on the same server must fail")
	}
}

func TestAddEgressRefusesInboundPort(t *testing.T) {
	svc, _, landing := egressTestSetup(t)
	egressTestInbound(t, svc.DB, 2, 21858, 0)
	if _, err := svc.AddEgress(&EgressInput{ServerId: landing.Id, SocksPort: 21858}); err == nil {
		t.Fatalf("an egress port that is an inbound listen port must fail")
	}
	if _, err := svc.AddEgress(&EgressInput{ServerId: landing.Id, SocksPort: 3500}); err == nil {
		t.Fatalf("an egress port that is a system port must fail")
	}
}

func TestDeployEgressRequiresDeployedBinding(t *testing.T) {
	svc, _, landing := egressTestSetup(t)
	eg := egressTestAdd(t, svc, landing.Id)
	svc.Deployer.SSH = &fakeSSHRunner{output: "EGRESS_ACTIVE\n"}
	if _, err := svc.DeployEgress(context.Background(), eg.Id); err == nil || !strings.Contains(err.Error(), "no deployed binding") {
		t.Fatalf("deploy without a deployed binding must fail with 'no deployed binding', got: %v", err)
	}
}

func TestDeployEgressProbesFromPanelHost(t *testing.T) {
	svc, relay, landing := egressTestSetup(t)
	eg := egressTestAdd(t, svc, landing.Id)
	// Deployed whole-mode binding from the panel host (relay) to the landing.
	if err := svc.DB.Create(&XRRelayBinding{RelayID: relay.Id, LandingID: landing.Id, Status: StatusDeployed, WGPort: 51820}).Error; err != nil {
		t.Fatalf("create binding: %v", err)
	}
	svc.Deployer.SSH = &fakeSSHRunner{output: "EGRESS_ACTIVE\n"}
	probed := 0
	svc.LocalRunner = func(_ context.Context, script string) (string, error) {
		probed++
		if !strings.Contains(script, "10.99.0.2") {
			t.Errorf("probe script must target the tunnel address, got:\n%s", script)
		}
		return "SOCKS5_TCP_OK latency_ms=3\nSOCKS5_HANDSHAKE_OK\nSOCKS5_TEST_OK latency_ms=3\n", nil
	}
	reloaded := 0
	svc.XrayReloader = func() error { reloaded++; return nil }

	row, err := svc.DeployEgress(context.Background(), eg.Id)
	if err != nil {
		t.Fatalf("DeployEgress: %v", err)
	}
	if row.Status != StatusDeployed {
		t.Fatalf("status = %q, want deployed", row.Status)
	}
	if row.DeployedAt == 0 {
		t.Fatalf("DeployedAt must be set")
	}
	if probed != 1 {
		t.Fatalf("the egress must be probed from the panel host exactly once, got %d", probed)
	}
	if reloaded != 1 {
		t.Fatalf("Xray must be reloaded once after deploy, got %d", reloaded)
	}
	if !strings.Contains(row.Log, "latency 3 ms") {
		t.Fatalf("deploy log must record the probe result: %s", row.Log)
	}
}

func TestDeployEgressProbeFailureMarksFailed(t *testing.T) {
	svc, relay, landing := egressTestSetup(t)
	eg := egressTestAdd(t, svc, landing.Id)
	if err := svc.DB.Create(&XRRelayBinding{RelayID: relay.Id, LandingID: landing.Id, Status: StatusDeployed, WGPort: 51820}).Error; err != nil {
		t.Fatalf("create binding: %v", err)
	}
	svc.Deployer.SSH = &fakeSSHRunner{output: "EGRESS_ACTIVE\n"}
	svc.LocalRunner = func(_ context.Context, _ string) (string, error) {
		return "ERROR: egress SOCKS5 10.99.0.2:1080 is not reachable from the panel host through the tunnel — the egress forwarder on the landing machine is not running\n", context.DeadlineExceeded
	}
	svc.XrayReloader = func() error { return nil }

	row, err := svc.DeployEgress(context.Background(), eg.Id)
	if err == nil || !strings.Contains(err.Error(), "probe") {
		t.Fatalf("a failed probe must fail the deploy with a probe error, got: %v", err)
	}
	if row.Status != StatusFailed {
		t.Fatalf("status = %q, want failed", row.Status)
	}
	if !strings.Contains(row.Log, "probe failed") {
		t.Fatalf("log must record the probe failure: %s", row.Log)
	}
}

func TestTestEgressProbesLocally(t *testing.T) {
	svc, relay, landing := egressTestSetup(t)
	eg := egressTestAdd(t, svc, landing.Id)
	// The probe dials the binding's landing tunnel address, so a
	// deployed binding must exist (index 0 -> 10.99.0.2).
	if err := svc.DB.Create(&XRRelayBinding{RelayID: relay.Id, LandingID: landing.Id, Status: StatusDeployed, WGPort: 51820}).Error; err != nil {
		t.Fatalf("create binding: %v", err)
	}
	svc.LocalRunner = func(_ context.Context, script string) (string, error) {
		if !strings.Contains(script, "10.99.0.2:1080") && !strings.Contains(script, "10.99.0.2") {
			t.Errorf("probe must target the tunnel address:\n%s", script)
		}
		return "SOCKS5_TCP_OK latency_ms=7\nSOCKS5_TEST_OK latency_ms=7\n", nil
	}
	res, err := svc.TestEgress(context.Background(), eg.Id)
	if err != nil {
		t.Fatalf("TestEgress: %v", err)
	}
	if !res.Reachable || res.LatencyMs != 7 {
		t.Fatalf("result = %+v, want reachable with 7 ms", res)
	}
	if res.Handshake {
		t.Fatalf("no SOCKS5_HANDSHAKE_OK in the output, so Handshake must be false")
	}
}

func TestCancelEgressRefusesWhenInboundsUseIt(t *testing.T) {
	svc, _, landing := egressTestSetup(t)
	eg := egressTestAdd(t, svc, landing.Id)
	egressTestDeploy(t, svc, eg)
	egressTestInbound(t, svc.DB, 2, 21858, landing.Id)
	fake := &fakeSSHRunner{output: "EGRESS_REMOVED\n"}
	svc.Deployer.SSH = fake
	svc.XrayReloader = func() error { return nil }
	if _, err := svc.CancelEgress(context.Background(), eg.Id); err == nil || !strings.Contains(err.Error(), "still used") {
		t.Fatalf("cancel must refuse while inbounds use the egress, got: %v", err)
	}
	if len(fake.scripts) != 0 {
		t.Fatalf("a refused cancel must not run any SSH, ran %d scripts", len(fake.scripts))
	}
}

func TestDeleteEgressRefusesWhenDeployedOrInUse(t *testing.T) {
	svc, _, landing := egressTestSetup(t)
	eg := egressTestAdd(t, svc, landing.Id)
	egressTestDeploy(t, svc, eg)
	if err := svc.DeleteEgress(eg.Id); err == nil || !strings.Contains(err.Error(), "deployed") {
		t.Fatalf("delete must refuse a deployed egress, got: %v", err)
	}
	// Pending again, but an inbound still points at the server.
	if err := svc.DB.Model(&XREgress{}).Where("id = ?", eg.Id).Update("status", StatusPending).Error; err != nil {
		t.Fatalf("mark pending: %v", err)
	}
	egressTestInbound(t, svc.DB, 2, 21858, landing.Id)
	if err := svc.DeleteEgress(eg.Id); err == nil || !strings.Contains(err.Error(), "still used") {
		t.Fatalf("delete must refuse while inbounds use the egress, got: %v", err)
	}
}
