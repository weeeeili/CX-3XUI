// Multi-egress tunnel addressing (2026-11-29): every binding owns one
// /30, one wg interface and one pair of tunnel IPs, derived from its
// index. Index 0 is the legacy greencloud addressing (xrpanel0,
// 10.99.0.1/10.99.0.2) and must survive untouched; a second binding
// gets index 1 (xrpanel1, 10.99.0.4/30, 10.99.0.5/10.99.0.6).
package xrpanel

import (
	"context"
	"strings"
	"testing"
)

func intPtr(n int) *int { return &n }

func TestTunnelParamsForIndex(t *testing.T) {
	tp, err := TunnelParamsForIndex(0)
	if err != nil {
		t.Fatal(err)
	}
	if tp.Subnet != "10.99.0.0/30" || tp.Interface != "xrpanel0" || tp.RelayIP != "10.99.0.1" || tp.LandingIP != "10.99.0.2" {
		t.Fatalf("index 0 must be the legacy addressing, got %+v", tp)
	}
	tp, err = TunnelParamsForIndex(1)
	if err != nil {
		t.Fatal(err)
	}
	if tp.Subnet != "10.99.0.4/30" || tp.Interface != "xrpanel1" || tp.RelayIP != "10.99.0.5" || tp.LandingIP != "10.99.0.6" {
		t.Fatalf("index 1 wrong: %+v", tp)
	}
	if _, err := TunnelParamsForIndex(63); err != nil {
		t.Fatalf("index 63 must be valid: %v", err)
	}
	for _, bad := range []int{-1, 64, 100} {
		if _, err := TunnelParamsForIndex(bad); err == nil {
			t.Fatalf("index %d must be rejected", bad)
		}
	}
}

func TestTunnelIndexMapLegacyBackfillInIDOrder(t *testing.T) {
	db := testServiceDB(t)
	// Two legacy rows, stored with no index at all (as a pre-fix DB
	// has them): the earliest must get 0, the second 1.
	var first, second XRRelayBinding
	for _, b := range []*XRRelayBinding{&first, &second} {
		*b = XRRelayBinding{RelayID: 1, LandingID: 2, WGPort: 51820, TunnelSubnet: DefaultTunnelSubnet, Status: StatusPending}
		if err := db.Create(b).Error; err != nil {
			t.Fatal(err)
		}
	}
	idx, err := tunnelIndexMap([]XRRelayBinding{second, first}) // unsorted input
	if err != nil {
		t.Fatal(err)
	}
	if idx[first.Id] != 0 || idx[second.Id] != 1 {
		t.Fatalf("legacy backfill must assign 0 then 1 in ID order, got %+v", idx)
	}
	// Persisted through the service: GetBinding backfills and fills
	// the derived API fields.
	svc := NewService(db)
	got, err := svc.GetBinding(first.Id)
	if err != nil {
		t.Fatal(err)
	}
	if got.TunnelIndex == nil || *got.TunnelIndex != 0 {
		t.Fatalf("first binding index = %v, want 0", got.TunnelIndex)
	}
	if got.TunnelSubnet != "10.99.0.0/30" || got.TunnelInterface != "xrpanel0" || got.TunnelRelayIP != "10.99.0.1" || got.TunnelLandingIP != "10.99.0.2" {
		t.Fatalf("first binding derived fields wrong: %+v", got)
	}
	got, err = svc.GetBinding(second.Id)
	if err != nil {
		t.Fatal(err)
	}
	if got.TunnelIndex == nil || *got.TunnelIndex != 1 || got.TunnelSubnet != "10.99.0.4/30" || got.TunnelInterface != "xrpanel1" {
		t.Fatalf("second binding must be index 1 / xrpanel1 / 10.99.0.4/30, got %+v", got)
	}
	// Backfill is idempotent: a second read changes nothing.
	again, err := svc.GetBinding(first.Id)
	if err != nil {
		t.Fatal(err)
	}
	if *again.TunnelIndex != 0 {
		t.Fatalf("re-read changed the index: %v", again.TunnelIndex)
	}
}

func TestAddBindingAllocatesIndexAndWGPort(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	relay := testServerWithCreds(t, db, "zoro", "127.0.0.1", 11809)
	landing := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
	other := testServerWithCreds(t, db, "tokyo", "203.0.113.9", 22)

	first, err := svc.AddBinding(&BindingInput{RelayID: relay.Id, LandingID: landing.Id})
	if err != nil {
		t.Fatal(err)
	}
	if first.TunnelIndex == nil || *first.TunnelIndex != 0 {
		t.Fatalf("first binding index = %v, want 0", first.TunnelIndex)
	}
	if first.WGPort != 51820 {
		t.Fatalf("first binding wgPort = %d, want 51820", first.WGPort)
	}
	if first.TunnelSubnet != "10.99.0.0/30" {
		t.Fatalf("first binding subnet = %q, want 10.99.0.0/30", first.TunnelSubnet)
	}
	second, err := svc.AddBinding(&BindingInput{RelayID: relay.Id, LandingID: other.Id})
	if err != nil {
		t.Fatal(err)
	}
	if second.TunnelIndex == nil || *second.TunnelIndex != 1 {
		t.Fatalf("second binding index = %v, want 1", second.TunnelIndex)
	}
	if second.WGPort != 51821 {
		t.Fatalf("second binding wgPort = %d, want 51821 (51820+index)", second.WGPort)
	}
	if second.TunnelSubnet != "10.99.0.4/30" || second.TunnelInterface != "xrpanel1" {
		t.Fatalf("second binding tunnel wrong: %+v", second)
	}
	// A deleted binding's index is reused (smallest free): deleting
	// requires cancel first, which removes the tunnel config and
	// keys from both servers, so the reused index starts clean.
	if err := svc.DeleteBinding(second.Id); err != nil {
		t.Fatal(err)
	}
	third, err := svc.AddBinding(&BindingInput{RelayID: relay.Id, LandingID: other.Id})
	if err != nil {
		t.Fatal(err)
	}
	if third.TunnelIndex == nil || *third.TunnelIndex != 1 {
		t.Fatalf("binding after a delete must reuse the freed index 1, got %v", indexStr(third.TunnelIndex))
	}
	if third.WGPort != 51821 {
		t.Fatalf("third binding wgPort = %d, want 51821", third.WGPort)
	}
}

func indexStr(p *int) string {
	if p == nil {
		return "<nil>"
	}
	return itoa(*p)
}

func TestInjectInboundEgressDialsPerBindingAddress(t *testing.T) {
	svc, relay, landing := egressTestSetup(t)
	other := testServerWithCreds(t, svc.DB, "tokyo", "203.0.113.9", 22)
	// Two tunnel bindings (both deployed), one per landing.
	for _, lid := range []int{landing.Id, other.Id} {
		b, err := svc.AddBinding(&BindingInput{RelayID: relay.Id, LandingID: lid})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.DB.Model(&XRRelayBinding{}).Where("id = ?", b.Id).Updates(map[string]any{"status": StatusDeployed, "mode": BindingModeTunnel}).Error; err != nil {
			t.Fatal(err)
		}
	}
	eg1 := egressTestAdd(t, svc, landing.Id)
	eg2 := egressTestAdd(t, svc, other.Id)
	egressTestDeploy(t, svc, eg1)
	egressTestDeploy(t, svc, eg2)
	egressTestInbound(t, svc.DB, 2, 21858, landing.Id)
	egressTestInbound(t, svc.DB, 3, 27296, other.Id)

	cfg := egressTestCfg()
	InjectInboundEgress(cfg, svc.DB)

	outbounds := socks5EgressOutbounds(t, cfg)
	ob1, ok := findOutbound(outbounds, EgressOutboundTag(landing.Id))
	if !ok {
		t.Fatalf("greencloud outbound missing: %+v", outbounds)
	}
	if addr := egressOutboundAddress(t, ob1); addr != "10.99.0.2" {
		t.Fatalf("greencloud outbound dials %q, want 10.99.0.2", addr)
	}
	ob2, ok := findOutbound(outbounds, EgressOutboundTag(other.Id))
	if !ok {
		t.Fatalf("tokyo outbound missing: %+v", outbounds)
	}
	if addr := egressOutboundAddress(t, ob2); addr != "10.99.0.6" {
		t.Fatalf("tokyo outbound dials %q, want 10.99.0.6 (its own binding's landing IP, not greencloud's)", addr)
	}
}

func egressOutboundAddress(t *testing.T, ob map[string]any) string {
	t.Helper()
	settings, _ := ob["settings"].(map[string]any)
	servers, _ := settings["servers"].([]any)
	if len(servers) != 1 {
		t.Fatalf("outbound servers = %+v, want exactly one", servers)
	}
	srv, _ := servers[0].(map[string]any)
	addr, _ := srv["address"].(string)
	return addr
}

func TestRelayWGScriptSecondBindingIsIsolated(t *testing.T) {
	b := &XRRelayBinding{WGPort: 51821, Mode: BindingModeTunnel}
	tp, err := TunnelParamsForIndex(1)
	if err != nil {
		t.Fatal(err)
	}
	script := relayWGScript(b, "relay-priv", "landing-pub", []int{3500, 11809}, b.EffectiveMode(), tp, false)
	for _, want := range []string{"xrpanel1", "10.99.0.5/32", "10.99.0.6/32", "ListenPort = 51821", "TUNNEL_DNAT_ABSENT", "TUNNEL_MASQ_ABSENT", "TUNNEL_WG_OK"} {
		if !strings.Contains(script, want) {
			t.Fatalf("second binding relay script must contain %q:\n%s", want, script)
		}
	}
	for _, banned := range []string{"xrpanel0", "10.99.0.1", "10.99.0.2", "DNAT --to-destination", "iptables -t nat -F XR-RELAY", "iptables -t nat -D PREROUTING -j XR-RELAY", "PostUp = iptables -t nat -N XR-RELAY"} {
		if strings.Contains(script, banned) {
			t.Fatalf("second binding relay script must not contain %q (it would touch the first binding):\n%s", banned, script)
		}
	}
	// Whole->tunnel switch of this binding DOES remove the chain.
	switched := relayWGScript(b, "relay-priv", "landing-pub", []int{3500}, b.EffectiveMode(), tp, true)
	if !strings.Contains(switched, "iptables -t nat -F XR-RELAY") {
		t.Fatalf("whole->tunnel switch must remove the XR-RELAY chain:\n%s", switched)
	}
	// Whole mode on index 1 DNATs to its own landing, on its own interface.
	b.Mode = BindingModeWhole
	whole := relayWGScript(b, "relay-priv", "landing-pub", []int{3500}, b.EffectiveMode(), tp, false)
	if !strings.Contains(whole, "DNAT --to-destination 10.99.0.6") {
		t.Fatalf("whole-mode script must DNAT to 10.99.0.6:\n%s", whole)
	}
	if !strings.Contains(whole, "POSTROUTING -o xrpanel1 -j MASQUERADE") {
		t.Fatalf("whole-mode script must MASQUERADE on xrpanel1:\n%s", whole)
	}
	if strings.Contains(whole, "10.99.0.2") {
		t.Fatalf("whole-mode script must not mention the first binding's landing:\n%s", whole)
	}
}

func TestLandingWGScriptSecondBindingIsIsolated(t *testing.T) {
	b := &XRRelayBinding{WGPort: 51821, Mode: BindingModeTunnel}
	relay := &XRServer{Address: "72.249.207.160"}
	tp, err := TunnelParamsForIndex(1)
	if err != nil {
		t.Fatal(err)
	}
	script := landingWGScript(b, relay, "landing-priv", "relay-pub", b.EffectiveMode(), tp)
	for _, want := range []string{"xrpanel1", "Address = 10.99.0.6/32", "AllowedIPs = 10.99.0.5/32", "Endpoint = 72.249.207.160:51821", "TUNNEL_ROUTE_RESTORED"} {
		if !strings.Contains(script, want) {
			t.Fatalf("second binding landing script must contain %q:\n%s", want, script)
		}
	}
	for _, banned := range []string{"xrpanel0", "10.99.0.1", "10.99.0.2", "ip route flush table 200", "fwmark 200", "PostUp = ip rule add from"} {
		if strings.Contains(script, banned) {
			t.Fatalf("second binding landing script must not contain %q (shared state of another binding):\n%s", banned, script)
		}
	}
	// The tunnel-mode route check is scoped to this binding's own
	// landing IP, so another binding's table-200 rules cannot fail it.
	if !strings.Contains(script, "from 10.99.0.6 lookup 200") {
		t.Fatalf("tunnel-mode route check must be scoped to this binding's landing IP:\n%s", script)
	}
}

func TestCancelBindingTunnelModeLeavesSharedChainAlone(t *testing.T) {
	d := &Deployer{SSH: &fakeSSHRunner{}}
	b := &XRRelayBinding{Id: 2, RelayID: 1, LandingID: 3, Mode: BindingModeTunnel, TunnelIndex: intPtr(1)}
	relay := &XRServer{Id: 1, Name: "zoro", Address: "127.0.0.1"}
	landing := &XRServer{Id: 3, Name: "tokyo", Address: "203.0.113.9"}
	fake := d.SSH.(*fakeSSHRunner)
	if _, err := d.CancelBinding(context.Background(), b, relay, landing); err != nil {
		t.Fatalf("CancelBinding: %v", err)
	}
	if len(fake.scripts) != 2 {
		t.Fatalf("cancel must run landing + relay scripts, got %d", len(fake.scripts))
	}
	for _, script := range fake.scripts {
		if !strings.Contains(script, "xrpanel1") {
			t.Fatalf("cancel script must use this binding's interface xrpanel1:\n%s", script)
		}
		if strings.Contains(script, "XR-RELAY") || strings.Contains(script, "xrpanel0") || strings.Contains(script, "flush table 200") || strings.Contains(script, "fwmark 200") {
			t.Fatalf("tunnel-mode cancel must not touch the shared chain / table 200 / the first binding:\n%s", script)
		}
	}
	// Whole-mode cancel DOES remove the shared chain (it owns it).
	b.Mode = BindingModeWhole
	fake.scripts = nil
	if _, err := d.CancelBinding(context.Background(), b, relay, landing); err != nil {
		t.Fatalf("CancelBinding whole: %v", err)
	}
	joined := strings.Join(fake.scripts, "\n")
	if !strings.Contains(joined, "XR-RELAY") || !strings.Contains(joined, "fwmark 200") {
		t.Fatalf("whole-mode cancel must remove the shared chain and fwmark rule:\n%s", joined)
	}
}

func TestDeploySecondWholeBindingRefused(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	relay := testServerWithCreds(t, db, "zoro", "127.0.0.1", 11809)
	landing := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
	other := testServerWithCreds(t, db, "tokyo", "203.0.113.9", 22)
	first, err := svc.AddBinding(&BindingInput{RelayID: relay.Id, LandingID: landing.Id})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.DB.Model(&XRRelayBinding{}).Where("id = ?", first.Id).Update("status", StatusDeployed).Error; err != nil {
		t.Fatal(err)
	}
	second, err := svc.AddBinding(&BindingInput{RelayID: relay.Id, LandingID: other.Id})
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeSSHRunner{}
	svc.Deployer.SSH = fake
	if _, err := svc.DeployBinding(context.Background(), second.Id); err == nil || !strings.Contains(err.Error(), "只能部署一个") {
		t.Fatalf("deploying a second whole-mode binding must be refused in Chinese, got: %v", err)
	}
	if len(fake.scripts) != 0 {
		t.Fatalf("a refused deploy must not run any SSH, ran %d scripts", len(fake.scripts))
	}
	// Tunnel mode on the same relay is fine (the refusal is about the
	// shared DNAT chain, not about a second tunnel).
	third, err := svc.AddBinding(&BindingInput{RelayID: relay.Id, LandingID: other.Id})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.DB.Model(&XRRelayBinding{}).Where("id = ?", third.Id).Update("mode", BindingModeTunnel).Error; err != nil {
		t.Fatal(err)
	}
	svc.Deployer.SSH = &fakeSSHRunner{output: "RELAY_WG_UP\nTUNNEL_DNAT_ABSENT\nTUNNEL_MASQ_ABSENT\nTUNNEL_WG_OK\nLANDING_WG_UP\nTUNNEL_ROUTE_RESTORED\n"}
	row, err := svc.DeployBinding(context.Background(), third.Id)
	if err != nil {
		t.Fatalf("deploying a second tunnel-mode binding must succeed, got: %v", err)
	}
	if row.Status != StatusDeployed {
		t.Fatalf("status = %q, want deployed", row.Status)
	}
}

func TestDeployBindingWGPortClashRefused(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	relay := testServerWithCreds(t, db, "zoro", "127.0.0.1", 11809)
	landing := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
	other := testServerWithCreds(t, db, "tokyo", "203.0.113.9", 22)
	first, err := svc.AddBinding(&BindingInput{RelayID: relay.Id, LandingID: landing.Id})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.DB.Model(&XRRelayBinding{}).Where("id = ?", first.Id).Updates(map[string]any{"status": StatusDeployed, "mode": BindingModeTunnel}).Error; err != nil {
		t.Fatal(err)
	}
	// A second binding on the same relay with the same WG listen port
	// (typed in by hand — AddBinding would have defaulted it to
	// 51821) must be refused before any SSH runs.
	second := &XRRelayBinding{RelayID: relay.Id, LandingID: other.Id, WGPort: 51820, Mode: BindingModeTunnel, Status: StatusPending}
	if err := svc.DB.Create(second).Error; err != nil {
		t.Fatal(err)
	}
	fake := &fakeSSHRunner{}
	svc.Deployer.SSH = fake
	if _, err := svc.DeployBinding(context.Background(), second.Id); err == nil || !strings.Contains(err.Error(), "WireGuard 端口 51820") {
		t.Fatalf("same WG port on the same relay must be refused, got: %v", err)
	}
	if len(fake.scripts) != 0 {
		t.Fatalf("a refused deploy must not run any SSH, ran %d scripts", len(fake.scripts))
	}
}

func TestCheckRemoteInboundPortIgnoresTunnelBindings(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	relay := testServerWithCreds(t, db, "zoro", "127.0.0.1", 11809)
	landing := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
	b, err := svc.AddBinding(&BindingInput{RelayID: relay.Id, LandingID: landing.Id})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.DB.Model(&XRRelayBinding{}).Where("id = ?", b.Id).Updates(map[string]any{"status": StatusDeployed, "mode": BindingModeTunnel}).Error; err != nil {
		t.Fatal(err)
	}
	// A tunnel-mode binding has no DNAT: any port on its relay is usable.
	if err := svc.CheckRemoteInboundPort(relay.Id, 27150, 0); err != nil {
		t.Fatalf("tunnel-mode binding must not block a port on its relay: %v", err)
	}
	// The same binding in whole mode DOES block it (unless reserved).
	if err := svc.DB.Model(&XRRelayBinding{}).Where("id = ?", b.Id).Update("mode", BindingModeWhole).Error; err != nil {
		t.Fatal(err)
	}
	if err := svc.CheckRemoteInboundPort(relay.Id, 27150, 0); err == nil || !strings.Contains(err.Error(), "DNAT") {
		t.Fatalf("whole-mode binding must block an unreserved port, got: %v", err)
	}
}

func TestDeployRuleReservesListenPort(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	relay := testServerWithCreds(t, db, "zoro", "127.0.0.1", 11809)
	landing := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
	rule, err := svc.AddRule(&RuleInput{RelayID: relay.Id, LandingID: landing.Id, ListenPort: 32865, TargetPort: 59596, Protocol: "tcp+udp", Tool: "gost"})
	if err != nil {
		t.Fatal(err)
	}
	svc.Deployer.SSH = &fakeSSHRunner{output: "RULE_DEPLOYED\n"}
	row, err := svc.DeployRule(context.Background(), rule.Id)
	if err != nil {
		t.Fatalf("DeployRule: %v", err)
	}
	if row.Status != StatusDeployed {
		t.Fatalf("status = %q, want deployed", row.Status)
	}
	srv, err := svc.GetServer(relay.Id)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range ParseReservedPorts(srv.ReservedPorts) {
		if p == 32865 {
			found = true
		}
	}
	if !found {
		t.Fatalf("rule listen port 32865 must be reserved on the relay (reserved=%q), or a whole-mode DNAT chain would steal its traffic", srv.ReservedPorts)
	}
	// Deleting the (cancelled) rule releases the port again.
	if _, err := svc.CancelRule(context.Background(), rule.Id); err != nil {
		t.Fatalf("CancelRule: %v", err)
	}
	if err := svc.DeleteRule(rule.Id); err != nil {
		t.Fatalf("DeleteRule: %v", err)
	}
	srv, err = svc.GetServer(relay.Id)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ParseReservedPorts(srv.ReservedPorts) {
		if p == 32865 {
			t.Fatalf("rule listen port must be released on delete, reserved=%q", srv.ReservedPorts)
		}
	}
}

func TestEgressDeployScriptBindsOwnTunnelAddress(t *testing.T) {
	eg := &XREgress{Id: 8, ServerId: 3, SocksPort: 1080, Username: "egress"}
	tp, err := TunnelParamsForIndex(1)
	if err != nil {
		t.Fatal(err)
	}
	script := egressDeployScript(eg, "secret-2", "10.99.0.6", tp)
	if !strings.Contains(script, "socks5://egress:secret-2@10.99.0.6:1080") {
		t.Fatalf("second egress must bind its own tunnel address 10.99.0.6:\n%s", script)
	}
	if strings.Contains(script, "10.99.0.2") {
		t.Fatalf("second egress script must not mention the first binding's address:\n%s", script)
	}
	probe := egressProbeScript(eg, "secret-2", "10.99.0.6")
	if !strings.Contains(probe, "10.99.0.6:1080") {
		t.Fatalf("second egress probe must target 10.99.0.6:1080:\n%s", probe)
	}
	if !strings.Contains(probe, "is reachable but did not answer a SOCKS5 handshake") {
		t.Fatalf("probe error wording must read as one 'reachable':\n%s", probe)
	}
	if strings.Contains(probe, "is reachable but it is reachable") {
		t.Fatalf("probe error repeats 'reachable':\n%s", probe)
	}
}

func TestSetBindingModeWholeRefusedWhileAnotherWholeDeployed(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	relay := testServerWithCreds(t, db, "zoro", "127.0.0.1", 11809)
	landing := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
	other := testServerWithCreds(t, db, "tokyo", "203.0.113.9", 22)
	first, err := svc.AddBinding(&BindingInput{RelayID: relay.Id, LandingID: landing.Id})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.DB.Model(&XRRelayBinding{}).Where("id = ?", first.Id).Update("status", StatusDeployed).Error; err != nil {
		t.Fatal(err)
	}
	second, err := svc.AddBinding(&BindingInput{RelayID: relay.Id, LandingID: other.Id})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.DB.Model(&XRRelayBinding{}).Where("id = ?", second.Id).Update("mode", BindingModeTunnel).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetBindingMode(context.Background(), second.Id, BindingModeWhole); err == nil || !strings.Contains(err.Error(), "只能部署一个") {
		t.Fatalf("switching a second binding to whole mode must be refused, got: %v", err)
	}
	// The mode must be untouched by the refused switch.
	row, err := svc.GetBinding(second.Id)
	if err != nil {
		t.Fatal(err)
	}
	if row.EffectiveMode() != BindingModeTunnel {
		t.Fatalf("refused switch must leave the mode at tunnel, got %q", row.Mode)
	}
}
