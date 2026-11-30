package xrpanel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// SOCKS5 by Xray routing (option A): a deployed relay is one socks
// outbound + one routing rule in the panel host's Xray config, derived
// from the xr_socks5_relays row at config-build time. The phone keeps
// importing its normal VMess/VLESS node.

// testDBOnly opens an in-memory database with no tables migrated at
// all, for fail-soft paths that must survive a missing table.
func testDBOnly(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	return db
}

func socks5EgressSetup(t *testing.T, relayAddr string) (*Service, XRServer, int, int) {
	t.Helper()
	db := testServiceDB(t)
	svc := NewService(db)
	relay := testServerWithCreds(t, db, "zoro", relayAddr, 11809)
	clientID := testClient(t, db, "tw-1@example.com", "04be0023-a54f-41ed-a0fd-282ac37f233a")
	testInboundRow(t, db, 4, 58542, model.VMESS, `{"clients":[]}`)
	if err := db.Create(&model.ClientInbound{ClientId: clientID, InboundId: 4}).Error; err != nil {
		t.Fatalf("link client to inbound: %v", err)
	}
	return svc, relay, clientID, 4
}

func socks5EgressAdd(t *testing.T, svc *Service, relayID, clientID, inboundID int) *XRSocks5Relay {
	t.Helper()
	row, err := svc.AddSocks5(&Socks5Input{
		RelayID: relayID, ClientID: clientID, InboundID: inboundID,
		SocksIP: "202.160.95.100", SocksPort: 443, Username: "u1", Password: "p1",
	})
	if err != nil {
		t.Fatalf("AddSocks5: %v", err)
	}
	return row
}

func socks5EgressCfg() *xray.Config {
	return &xray.Config{
		OutboundConfigs: json_util.RawMessage(`[{"tag":"direct","protocol":"freedom"}]`),
		RouterConfig:    json_util.RawMessage(`{"rules":[{"type":"field","outboundTag":"direct"}]}`),
	}
}

func socks5EgressOutbounds(t *testing.T, cfg *xray.Config) []any {
	t.Helper()
	var out []any
	if err := json.Unmarshal(cfg.OutboundConfigs, &out); err != nil {
		t.Fatalf("unmarshal outbounds: %v", err)
	}
	return out
}

func socks5EgressRules(t *testing.T, cfg *xray.Config) []any {
	t.Helper()
	var routing map[string]any
	if err := json.Unmarshal(cfg.RouterConfig, &routing); err != nil {
		t.Fatalf("unmarshal routing: %v", err)
	}
	rules, _ := routing["rules"].([]any)
	return rules
}

func findOutbound(outbounds []any, tag string) (map[string]any, bool) {
	for _, o := range outbounds {
		if m, ok := o.(map[string]any); ok && m["tag"] == tag {
			return m, true
		}
	}
	return nil, false
}

func findRule(rules []any, outboundTag string) (map[string]any, bool) {
	for _, r := range rules {
		if m, ok := r.(map[string]any); ok && m["outboundTag"] == outboundTag {
			return m, true
		}
	}
	return nil, false
}

func TestInjectSocks5EgressAddsOutboundAndRule(t *testing.T) {
	svc, relay, clientID, inboundID := socks5EgressSetup(t, "127.0.0.1")
	row := socks5EgressAdd(t, svc, relay.Id, clientID, inboundID)
	if err := svc.DB.Model(&XRSocks5Relay{}).Where("id = ?", row.Id).Update("status", StatusDeployed).Error; err != nil {
		t.Fatalf("mark deployed: %v", err)
	}
	tag := Socks5OutboundTag(row.Id)

	cfg := socks5EgressCfg()
	InjectSocks5Egress(cfg, svc.DB)

	outbounds := socks5EgressOutbounds(t, cfg)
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
	if srv["address"] != "202.160.95.100" || srv["port"] != float64(443) {
		t.Fatalf("outbound server = %+v, want 202.160.95.100:443", srv)
	}
	users, _ := srv["users"].([]any)
	if len(users) != 1 {
		t.Fatalf("outbound users = %+v, want exactly one", users)
	}
	user, _ := users[0].(map[string]any)
	if user["user"] != "u1" || user["pass"] != "p1" {
		t.Fatalf("outbound user = %+v, want u1/p1", user)
	}

	rules := socks5EgressRules(t, cfg)
	rule, ok := findRule(rules, tag)
	if !ok {
		t.Fatalf("routing rule for %q missing in %+v", tag, rules)
	}
	if rule["type"] != "field" {
		t.Fatalf("rule type = %v, want field", rule["type"])
	}
	if fmt.Sprint(rule["user"]) != "[tw-1@example.com]" {
		t.Fatalf("rule user = %v, want [tw-1@example.com]", rule["user"])
	}
	if fmt.Sprint(rule["inboundTag"]) != "[in-test-4]" {
		t.Fatalf("rule inboundTag = %v, want [in-test-4]", rule["inboundTag"])
	}
	// The rule must come before the template's own rules (ahead of the
	// catch-all): it is the first rule in the array.
	if len(rules) == 0 {
		t.Fatalf("injected rule must be first, rules = %+v", rules)
	}
	if first, _ := rules[0].(map[string]any); first["outboundTag"] != tag {
		t.Fatalf("injected rule must be first, rules = %+v", rules)
	}
	// The admin's own outbound survives untouched.
	if _, ok := findOutbound(outbounds, "direct"); !ok {
		t.Fatalf("admin outbound %q must survive injection", "direct")
	}
}

func TestInjectSocks5EgressIdempotent(t *testing.T) {
	svc, relay, clientID, inboundID := socks5EgressSetup(t, "127.0.0.1")
	row := socks5EgressAdd(t, svc, relay.Id, clientID, inboundID)
	if err := svc.DB.Model(&XRSocks5Relay{}).Where("id = ?", row.Id).Update("status", StatusDeployed).Error; err != nil {
		t.Fatalf("mark deployed: %v", err)
	}
	tag := Socks5OutboundTag(row.Id)

	cfg := socks5EgressCfg()
	InjectSocks5Egress(cfg, svc.DB)
	InjectSocks5Egress(cfg, svc.DB)

	outbounds := socks5EgressOutbounds(t, cfg)
	count := 0
	for _, o := range outbounds {
		if m, ok := o.(map[string]any); ok && m["tag"] == tag {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("outbound %q appears %d times after double injection, want 1", tag, count)
	}
	rules := socks5EgressRules(t, cfg)
	count = 0
	for _, r := range rules {
		if m, ok := r.(map[string]any); ok && m["outboundTag"] == tag {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("rule for %q appears %d times after double injection, want 1", tag, count)
	}
}

func TestInjectSocks5EgressSkipsPendingAndRemoteRelay(t *testing.T) {
	svc, relay, clientID, inboundID := socks5EgressSetup(t, "127.0.0.1")
	// Pending row: never injected.
	pending := socks5EgressAdd(t, svc, relay.Id, clientID, inboundID)
	// Deployed row whose relay is another server: never injected
	// (its Xray is not this panel host's).
	remote := testServerWithCreds(t, svc.DB, "elsewhere", "203.0.113.5", 22)
	remoteRow := socks5EgressAdd(t, svc, remote.Id, clientID, inboundID)
	if err := svc.DB.Model(&XRSocks5Relay{}).Where("id = ?", remoteRow.Id).Update("status", StatusDeployed).Error; err != nil {
		t.Fatalf("mark deployed: %v", err)
	}

	cfg := socks5EgressCfg()
	InjectSocks5Egress(cfg, svc.DB)
	for _, tag := range []string{Socks5OutboundTag(pending.Id), Socks5OutboundTag(remoteRow.Id)} {
		if _, ok := findOutbound(socks5EgressOutbounds(t, cfg), tag); ok {
			t.Fatalf("outbound %q must not be injected", tag)
		}
		if _, ok := findRule(socks5EgressRules(t, cfg), tag); ok {
			t.Fatalf("rule for %q must not be injected", tag)
		}
	}
}

func TestInjectSocks5EgressNilDBAndMissingTable(t *testing.T) {
	cfg := socks5EgressCfg()
	beforeOut, beforeRoute := string(cfg.OutboundConfigs), string(cfg.RouterConfig)
	InjectSocks5Egress(cfg, nil)
	if string(cfg.OutboundConfigs) != beforeOut || string(cfg.RouterConfig) != beforeRoute {
		t.Fatalf("nil db must leave the config untouched")
	}
	// A database without the xr tables at all must not panic either.
	db := testDBOnly(t)
	InjectSocks5Egress(cfg, db)
	if string(cfg.OutboundConfigs) != beforeOut || string(cfg.RouterConfig) != beforeRoute {
		t.Fatalf("missing table must leave the config untouched")
	}
}

func TestIsLocalServer(t *testing.T) {
	if !isLocalServer("127.0.0.1") {
		t.Errorf("127.0.0.1 must be local")
	}
	if !isLocalServer("localhost") {
		t.Errorf("localhost must be local")
	}
	if isLocalServer("203.0.113.5") {
		t.Errorf("203.0.113.5 must not be local")
	}
	if isLocalServer("") {
		t.Errorf("empty address must not be local")
	}
}

func TestDeploySocks5RoutesViaXray(t *testing.T) {
	svc, relay, clientID, inboundID := socks5EgressSetup(t, "127.0.0.1")
	row := socks5EgressAdd(t, svc, relay.Id, clientID, inboundID)
	reloads := 0
	svc.XrayReloader = func() error { reloads++; return nil }
	// Probe succeeds; the gost-removal step runs too (same canned
	// output for both SSH calls).
	svc.Deployer.SSH = &fakeSSHRunner{output: "SOCKS5_TCP_OK latency_ms=42\nSOCKS5_HANDSHAKE_OK\nSOCKS5_TEST_OK latency_ms=42\nSOCKS5_REMOVED\n"}

	deployed, err := svc.DeploySocks5(context.Background(), row.Id)
	if err != nil {
		t.Fatalf("DeploySocks5: %v", err)
	}
	if deployed.Status != StatusDeployed {
		t.Fatalf("status = %q, want deployed", deployed.Status)
	}
	if reloads != 1 {
		t.Fatalf("Xray reloads = %d, want 1", reloads)
	}
	// The deployed row now injects its outbound + rule.
	cfg := socks5EgressCfg()
	InjectSocks5Egress(cfg, svc.DB)
	tag := Socks5OutboundTag(row.Id)
	if _, ok := findOutbound(socks5EgressOutbounds(t, cfg), tag); !ok {
		t.Fatalf("outbound %q missing after deploy", tag)
	}
	if _, ok := findRule(socks5EgressRules(t, cfg), tag); !ok {
		t.Fatalf("rule for %q missing after deploy", tag)
	}

	// Deploying again replaces, never duplicates, and reloads again.
	if _, err := svc.DeploySocks5(context.Background(), row.Id); err != nil {
		t.Fatalf("second DeploySocks5: %v", err)
	}
	if reloads != 2 {
		t.Fatalf("Xray reloads = %d, want 2 after re-deploy", reloads)
	}
	cfg2 := socks5EgressCfg()
	InjectSocks5Egress(cfg2, svc.DB)
	InjectSocks5Egress(cfg2, svc.DB)
	count := 0
	for _, o := range socks5EgressOutbounds(t, cfg2) {
		if m, ok := o.(map[string]any); ok && m["tag"] == tag {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("outbound %q appears %d times after re-deploy, want 1", tag, count)
	}

	// Cancel removes the route and reloads; a fresh config has nothing.
	cancelled, err := svc.CancelSocks5(context.Background(), row.Id)
	if err != nil {
		t.Fatalf("CancelSocks5: %v", err)
	}
	if cancelled.Status != StatusPending {
		t.Fatalf("status after cancel = %q, want pending", cancelled.Status)
	}
	if reloads != 3 {
		t.Fatalf("Xray reloads = %d, want 3 after cancel", reloads)
	}
	cfg3 := socks5EgressCfg()
	InjectSocks5Egress(cfg3, svc.DB)
	if _, ok := findOutbound(socks5EgressOutbounds(t, cfg3), tag); ok {
		t.Fatalf("outbound %q must be gone after cancel", tag)
	}
	if _, ok := findRule(socks5EgressRules(t, cfg3), tag); ok {
		t.Fatalf("rule for %q must be gone after cancel", tag)
	}
}

func TestDeploySocks5ProbeFailureChangesNothing(t *testing.T) {
	svc, relay, clientID, inboundID := socks5EgressSetup(t, "127.0.0.1")
	row := socks5EgressAdd(t, svc, relay.Id, clientID, inboundID)
	reloads := 0
	svc.XrayReloader = func() error { reloads++; return nil }
	fake := &fakeSSHRunner{
		output: "ERROR: landing SOCKS5 202.160.95.100:443 is not reachable from the relay — the SOCKS5 on the landing machine is not running, or the landing IP/port is wrong; fix it and deploy again\n",
		err:    errors.New("ssh exec failed"),
	}
	svc.Deployer.SSH = fake

	_, err := svc.DeploySocks5(context.Background(), row.Id)
	if err == nil || !strings.Contains(err.Error(), "not reachable") {
		t.Fatalf("unreachable landing must fail with 'not reachable', got: %v", err)
	}
	if reloads != 0 {
		t.Fatalf("Xray reloads = %d, want 0 when the probe fails", reloads)
	}
	if len(fake.scripts) != 1 {
		t.Fatalf("probe failure must stop after the probe (1 SSH call), got %d", len(fake.scripts))
	}
	after, err := svc.GetSocks5(row.Id)
	if err != nil {
		t.Fatalf("GetSocks5: %v", err)
	}
	if after.Status != StatusPending {
		t.Fatalf("status = %q, want pending (nothing deployed)", after.Status)
	}
	cfg := socks5EgressCfg()
	InjectSocks5Egress(cfg, svc.DB)
	if _, ok := findOutbound(socks5EgressOutbounds(t, cfg), Socks5OutboundTag(row.Id)); ok {
		t.Fatalf("no outbound must be injected after a failed deploy")
	}
}

func TestDeploySocks5RemoteRelayRefused(t *testing.T) {
	svc, _, clientID, inboundID := socks5EgressSetup(t, "127.0.0.1")
	remote := testServerWithCreds(t, svc.DB, "elsewhere", "203.0.113.5", 22)
	row := socks5EgressAdd(t, svc, remote.Id, clientID, inboundID)
	reloads := 0
	svc.XrayReloader = func() error { reloads++; return nil }
	fake := &fakeSSHRunner{output: "SOCKS5_TEST_OK latency_ms=1\n"}
	svc.Deployer.SSH = fake

	_, err := svc.DeploySocks5(context.Background(), row.Id)
	if err == nil || !strings.Contains(err.Error(), "panel host") {
		t.Fatalf("remote relay must fail with a 'panel host' error, got: %v", err)
	}
	if reloads != 0 {
		t.Fatalf("Xray reloads = %d, want 0 for a refused deploy", reloads)
	}
	if len(fake.scripts) != 0 {
		t.Fatalf("refused deploy must not SSH anywhere, got %d scripts", len(fake.scripts))
	}
	after, err := svc.GetSocks5(row.Id)
	if err != nil {
		t.Fatalf("GetSocks5: %v", err)
	}
	if after.Status != StatusPending {
		t.Fatalf("status = %q, want pending", after.Status)
	}
}

func TestDeploySocks5WithoutReloaderFailsClearly(t *testing.T) {
	svc, relay, clientID, inboundID := socks5EgressSetup(t, "127.0.0.1")
	row := socks5EgressAdd(t, svc, relay.Id, clientID, inboundID)
	// No XrayReloader wired: the probe runs, then the deploy must fail
	// instead of recording deployed with no routing applied.
	svc.Deployer.SSH = &fakeSSHRunner{output: "SOCKS5_TCP_OK latency_ms=42\nSOCKS5_HANDSHAKE_OK\nSOCKS5_TEST_OK latency_ms=42\nSOCKS5_REMOVED\n"}

	_, err := svc.DeploySocks5(context.Background(), row.Id)
	if err == nil || !strings.Contains(err.Error(), "not wired") {
		t.Fatalf("missing reloader must fail with 'not wired', got: %v", err)
	}
	after, err := svc.GetSocks5(row.Id)
	if err != nil {
		t.Fatalf("GetSocks5: %v", err)
	}
	if after.Status != StatusFailed {
		t.Fatalf("status = %q, want failed (row rolled back after the reload failed)", after.Status)
	}
}
