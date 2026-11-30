package xrpanel

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// testServiceDB is testRelayDB plus the panel tables the new features
// read: inbounds and the normalized clients/client_inbounds tables.
func testServiceDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	models := append(AllModels(), &model.Inbound{}, &model.ClientRecord{}, &model.ClientInbound{})
	if err := db.AutoMigrate(models...); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

func testClient(t *testing.T, db *gorm.DB, email, uuid string) int {
	t.Helper()
	row := model.ClientRecord{Email: email, UUID: uuid, Enable: true}
	if err := db.Create(&row).Error; err != nil {
		t.Fatalf("create client %s: %v", email, err)
	}
	return row.Id
}

func testInboundRow(t *testing.T, db *gorm.DB, id, port int, protocol model.Protocol, settings string) {
	t.Helper()
	row := model.Inbound{Id: id, Remark: "test", Port: port, Protocol: protocol, Tag: fmt.Sprintf("in-test-%d", id), Settings: settings, Enable: true}
	if err := db.Create(&row).Error; err != nil {
		t.Fatalf("create inbound %d: %v", id, err)
	}
}

// testServerWithCreds is a server row that passes AuthConfigured (the
// password is a dummy ciphertext — the fake SSH runner never decrypts
// it; ProbeTarget only checks AuthConfigured before dialing).
func testServerWithCreds(t *testing.T, db *gorm.DB, name, address string, sshPort int) XRServer {
	t.Helper()
	row := XRServer{Name: name, Address: address, SSHPort: sshPort, AuthType: "password", PasswordEncrypted: "dummy-ciphertext"}
	if err := db.Create(&row).Error; err != nil {
		t.Fatalf("create server %s: %v", name, err)
	}
	return row
}

// --- (a) clients injection into remote configs ---

func TestBuildRemoteInboundConfigWithClientsInjectsDBClients(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	// The inbound's settings carry NO clients (the HK-1 failure mode):
	// the clients live only in the normalized tables.
	testInboundRow(t, db, 4, 21858, model.VMESS, `{"decryption":"none"}`)
	c1 := testClient(t, db, "hk1-phone@example.com", "8ab3538b-1c73-4023-86e0-2a537b85bfda")
	c2 := testClient(t, db, "hk1-pc@example.com", "6dcab657-20c6-4659-b80f-339f07a6e6b8")
	if err := db.Create(&model.ClientInbound{ClientId: c1, InboundId: 4}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.ClientInbound{ClientId: c2, InboundId: 4}).Error; err != nil {
		t.Fatal(err)
	}
	clients, err := svc.loadInboundClients(4)
	if err != nil {
		t.Fatalf("loadInboundClients: %v", err)
	}
	if len(clients) != 2 {
		t.Fatalf("want 2 clients, got %d", len(clients))
	}
	ib := &model.Inbound{Id: 4, Remark: "HK-1", Port: 21858, Protocol: model.VMESS, Tag: "in-21858", Settings: `{"decryption":"none"}`, StreamSettings: `{"network":"ws","security":"tls","tlsSettings":{"serverName":"zroo.ccwu.cc"}}`}
	raw, core, _, err := BuildRemoteInboundConfigWithClients(ib, clients)
	if err != nil {
		t.Fatalf("BuildRemoteInboundConfigWithClients: %v", err)
	}
	if core != CoreXray {
		t.Fatalf("core = %q, want xray", core)
	}
	if !strings.Contains(raw, "8ab3538b-1c73-4023-86e0-2a537b85bfda") || !strings.Contains(raw, "6dcab657-20c6-4659-b80f-339f07a6e6b8") {
		t.Fatalf("remote config must contain both DB client UUIDs:\n%s", raw)
	}
	// The generated config must parse and carry exactly two clients.
	var cfg struct {
		Inbounds []struct {
			Settings struct {
				Clients []struct {
					ID    string `json:"id"`
					Email string `json:"email"`
				} `json:"clients"`
			} `json:"settings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("config is not valid JSON: %v", err)
	}
	if len(cfg.Inbounds) != 1 || len(cfg.Inbounds[0].Settings.Clients) != 2 {
		t.Fatalf("want 2 clients in config, got %+v", cfg.Inbounds)
	}
}

func TestBuildRemoteInboundConfigFailsWithNoClients(t *testing.T) {
	ib := &model.Inbound{Id: 5, Remark: "empty", Port: 27150, Protocol: model.VMESS, Tag: "in-27150", Settings: `{"decryption":"none"}`}
	if _, _, _, err := BuildRemoteInboundConfig(ib); err == nil {
		t.Fatal("plain build with no clients must fail hard, not deploy a unit that authenticates nobody")
	}
	if _, _, _, err := BuildRemoteInboundConfigWithClients(ib, nil); err == nil {
		t.Fatal("build with no DB clients must fail hard")
	}
}

func TestMergeInboundClientsDuplicateEmailFails(t *testing.T) {
	ib := &model.Inbound{Id: 6, Remark: "dup", Port: 27151, Protocol: model.VMESS}
	settings := map[string]any{"clients": []any{}}
	// Two different UUIDs on one email — the 2026-11-28 crash
	// ("User hk1@example.com already exists", Xray exit 23).
	// Enable must be true: mergeInboundClients skips disabled clients,
	// the same filter the DB loader applies.
	dup := []model.Client{
		{ID: "11111111-1111-4111-8111-111111111111", Email: "hk1@example.com", Enable: true},
		{ID: "22222222-2222-4222-8222-222222222222", Email: "hk1@example.com", Enable: true},
	}
	if _, err := mergeInboundClients(ib, settings, dup); err == nil {
		t.Fatal("duplicate client email must fail hard")
	} else if !strings.Contains(err.Error(), "duplicate client email") {
		t.Fatalf("error must name the duplicate email, got: %v", err)
	}
	// Same identity twice is a dedupe, not an error.
	same := []model.Client{
		{ID: "11111111-1111-4111-8111-111111111111", Email: "hk1@example.com", Enable: true},
		{ID: "11111111-1111-4111-8111-111111111111", Email: "hk1@example.com", Enable: true},
	}
	merged, err := mergeInboundClients(ib, settings, same)
	if err != nil {
		t.Fatalf("same identity twice must dedupe, got: %v", err)
	}
	if len(merged) != 1 {
		t.Fatalf("want 1 merged client, got %d", len(merged))
	}
}

// --- (1) reserved-port auto-add ---

func TestReserveInboundPortAndSync(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	relay := XRServer{Name: "zoro", Address: "72.249.207.160", SSHPort: 11809, ReservedPorts: "3500"}
	landing := XRServer{Name: "greencloud", Address: "96.9.228.8", SSHPort: 22}
	if err := db.Create(&relay).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&landing).Error; err != nil {
		t.Fatal(err)
	}
	db.Create(&XRRelayBinding{RelayID: relay.Id, LandingID: landing.Id, Status: StatusDeployed})

	added, err := svc.ReserveInboundPort(relay.Id, 27150)
	if err != nil || !added {
		t.Fatalf("ReserveInboundPort(27150) = %v, %v; want added=true, nil", added, err)
	}
	added, err = svc.ReserveInboundPort(relay.Id, 27150)
	if err != nil || added {
		t.Fatalf("second reserve must be a no-op: added=%v err=%v", added, err)
	}
	// System ports can never be an inbound port.
	for _, p := range []int{PanelPort, DefaultSubPort, 11809, DefaultWireGuardPort} {
		if _, err := svc.ReserveInboundPort(relay.Id, p); err == nil {
			t.Fatalf("ReserveInboundPort(%d) must fail — system port", p)
		}
	}
	row, _ := svc.GetServer(relay.Id)
	if row.ReservedPorts != "3500,27150" {
		t.Fatalf("reserved ports = %q, want %q", row.ReservedPorts, "3500,27150")
	}

	// Sync: local inbound US-1 (27150) belongs on the relay; remote
	// HK-1 (21858, deployed to greencloud) must NOT be reserved on
	// the relay — its traffic DNATs through to greencloud; a remote
	// inbound deployed to the relay itself (30176) must be.
	testInboundRow(t, db, 4, 27150, model.VMESS, `{"clients":[{"id":"u1","email":"us1@example.com"}]}`)
	testInboundRow(t, db, 2, 21858, model.VMESS, `{"clients":[{"id":"u2","email":"hk1@example.com"}]}`)
	testInboundRow(t, db, 9, 30176, model.VMESS, `{"clients":[{"id":"u3","email":"r1@example.com"}]}`)
	db.Create(&XRRemoteInbound{InboundId: 2, ServerId: landing.Id, Status: StatusDeployed})
	db.Create(&XRRemoteInbound{InboundId: 9, ServerId: relay.Id, Status: StatusDeployed})
	addedPorts, err := svc.SyncReservedInboundPorts(relay.Id)
	if err != nil {
		t.Fatalf("SyncReservedInboundPorts: %v", err)
	}
	for _, want := range []int{30176} {
		found := false
		for _, p := range addedPorts {
			if p == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("sync must add %d, added=%v", want, addedPorts)
		}
	}
	row, _ = svc.GetServer(relay.Id)
	for _, p := range ParseReservedPorts(row.ReservedPorts) {
		if p == 21858 {
			t.Fatalf("remote-to-landing port 21858 must NOT be reserved on the relay (traffic DNATs through): %q", row.ReservedPorts)
		}
	}
	// CheckRemoteInboundPort now passes for a reserved local port…
	if err := svc.CheckRemoteInboundPort(relay.Id, 27150, 4); err != nil {
		t.Fatalf("reserved local port must pass the check: %v", err)
	}
	// …and still rejects a system port.
	if err := svc.CheckRemoteInboundPort(relay.Id, 3500, 0); err == nil {
		t.Fatal("panel port must still be rejected")
	}
}

// --- (2) binding update guard ---

func TestUpdateBindingDeployRequiresDeployed(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	relay := XRServer{Name: "zoro", Address: "72.249.207.160", SSHPort: 11809}
	landing := XRServer{Name: "greencloud", Address: "96.9.228.8", SSHPort: 22}
	db.Create(&relay)
	db.Create(&landing)
	db.Create(&XRRelayBinding{RelayID: relay.Id, LandingID: landing.Id, Status: StatusPending})
	if _, err := svc.UpdateBindingDeploy(context.Background(), 1); err == nil {
		t.Fatal("updating a pending binding must fail — use deploy, not update")
	}
}

// --- (3) preflight probe with a fake SSH runner ---

type fakeSSHRunner struct {
	scripts []string
	output  string
	err     error
}

func (f *fakeSSHRunner) Run(_ context.Context, _ *XRServer, script string) (string, error) {
	f.scripts = append(f.scripts, script)
	return f.output, f.err
}

func TestProbeTargetFindsBinaryAndStaleUnits(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	target := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
	// Unit 2 is tracked (deployed); unit 10 is stale.
	db.Create(&XRRemoteInbound{InboundId: 2, ServerId: target.Id, Status: StatusDeployed})
	fake := &fakeSSHRunner{output: "XR_BIN=/usr/local/x-ui/bin/xray-linux-amd64\nxrpanel-inbound-2.service\nxrpanel-inbound-10.service\n"}
	svc.Deployer.SSH = fake
	res, err := svc.ProbeTarget(context.Background(), target.Id, CoreXray)
	if err != nil {
		t.Fatalf("ProbeTarget: %v", err)
	}
	if res.BinaryPath != "/usr/local/x-ui/bin/xray-linux-amd64" {
		t.Fatalf("binary = %q", res.BinaryPath)
	}
	if len(res.StaleUnits) != 1 || res.StaleUnits[0] != "xrpanel-inbound-10.service" {
		t.Fatalf("stale units = %v, want only xrpanel-inbound-10.service", res.StaleUnits)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("stale units must produce a warning")
	}
}

func TestProbeTargetMissingBinaryFailsClearly(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	target := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
	svc.Deployer.SSH = &fakeSSHRunner{output: "XR_BIN=\n"}
	_, err := svc.ProbeTarget(context.Background(), target.Id, CoreXray)
	if err == nil || !strings.Contains(err.Error(), "binary not found") {
		t.Fatalf("missing binary must fail with 'binary not found', got: %v", err)
	}
}

func TestCleanupStaleRemoteUnitsRemovesOnlyStale(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	target := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
	db.Create(&XRRemoteInbound{InboundId: 2, ServerId: target.Id, Status: StatusDeployed})
	fake := &fakeSSHRunner{output: "XR_BIN=/usr/local/x-ui/bin/xray-linux-amd64\nxrpanel-inbound-2.service\nxrpanel-inbound-10.service\n"}
	svc.Deployer.SSH = fake
	removed, err := svc.CleanupStaleRemoteUnits(context.Background(), target.Id)
	if err != nil {
		t.Fatalf("CleanupStaleRemoteUnits: %v", err)
	}
	if len(removed) != 1 || removed[0] != "xrpanel-inbound-10.service" {
		t.Fatalf("removed = %v", removed)
	}
	// The second script (the cleanup) must touch only unit 10.
	cleanup := fake.scripts[len(fake.scripts)-1]
	if !strings.Contains(cleanup, "xrpanel-inbound-10.service") || !strings.Contains(cleanup, "/etc/xrpanel/inbounds/10.json") {
		t.Fatalf("cleanup script must remove unit 10 + its json:\n%s", cleanup)
	}
	if strings.Contains(cleanup, "xrpanel-inbound-2.service") {
		t.Fatalf("cleanup script must never touch the live unit 2:\n%s", cleanup)
	}
}

// --- (c) panel-domain unification + partial-save safety ---

func TestLoadRelayConfigPanelDomainAndPartialSave(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	relay := XRServer{Name: "zoro", Address: "72.249.207.160", SSHPort: 11809}
	landing := XRServer{Name: "greencloud", Address: "96.9.228.8", SSHPort: 22}
	db.Create(&relay)
	db.Create(&landing)
	db.Create(&XRRelayBinding{RelayID: relay.Id, LandingID: landing.Id, Status: StatusDeployed})
	db.Create(&XRRelayRule{RelayID: relay.Id, LandingID: landing.Id, ListenPort: 32865, TargetPort: 59596, Status: StatusDeployed, Enabled: true})
	db.Create(&XRRelayConfig{Id: 1, AutoReplace: true, PanelDomain: "zroo.ccwu.cc"})
	cfg := LoadRelayConfig(db)
	if len(cfg.Mappings) != 2 {
		t.Fatalf("want 2 mappings, got %+v", cfg.Mappings)
	}
	for _, m := range cfg.Mappings {
		if m.RelayAddress != "zroo.ccwu.cc" {
			t.Fatalf("mapping must use the panel domain, got %+v", m)
		}
	}
	// A partial save (toggle AutoReplace only) must not clear the
	// stored domain — the old plain-string DisplayAddressOverride
	// had exactly that bug.
	off := false
	if _, err := svc.SetRelayConfig(&RelayConfigInput{AutoReplace: &off}); err != nil {
		t.Fatalf("SetRelayConfig: %v", err)
	}
	row, err := svc.GetRelayConfig()
	if err != nil {
		t.Fatal(err)
	}
	if row.PanelDomain != "zroo.ccwu.cc" {
		t.Fatalf("partial save cleared panelDomain: %q", row.PanelDomain)
	}
	if row.AutoReplace {
		t.Fatal("partial save must apply AutoReplace=false")
	}
	// Setting the domain explicitly works, and clearing it works too.
	domain := "example.com"
	if _, err := svc.SetRelayConfig(&RelayConfigInput{PanelDomain: &domain}); err != nil {
		t.Fatal(err)
	}
	row, _ = svc.GetRelayConfig()
	if row.PanelDomain != "example.com" {
		t.Fatalf("panelDomain = %q", row.PanelDomain)
	}
	empty := ""
	if _, err := svc.SetRelayConfig(&RelayConfigInput{PanelDomain: &empty}); err != nil {
		t.Fatal(err)
	}
	row, _ = svc.GetRelayConfig()
	if row.PanelDomain != "" {
		t.Fatalf("panelDomain must clear to empty, got %q", row.PanelDomain)
	}
}

// --- (6) SOCKS5 reference validation ---

func TestValidateSocks5References(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	relay := XRServer{Name: "zoro", Address: "72.249.207.160", SSHPort: 11809}
	db.Create(&relay)
	clientID := testClient(t, db, "socks@example.com", "aaaaaaaa-1111-4111-8111-111111111111")
	testInboundRow(t, db, 4, 27150, model.VMESS, `{"clients":[{"id":"aaaaaaaa-1111-4111-8111-111111111111","email":"socks@example.com"}]}`)
	db.Create(&model.ClientInbound{ClientId: clientID, InboundId: 4})

	valid := &Socks5Input{RelayID: relay.Id, ClientID: clientID, InboundID: 4, SocksIP: "96.9.228.8", SocksPort: 10808, Username: "u1", Password: "p1"}
	if err := svc.validateSocks5References(valid, 0); err != nil {
		t.Fatalf("valid SOCKS5 input must pass: %v", err)
	}
	cases := []struct {
		name string
		mut  func(*Socks5Input)
		want string
	}{
		{"missing client", func(in *Socks5Input) { in.ClientID = 0 }, "clientId is required"},
		{"missing inbound", func(in *Socks5Input) { in.InboundID = 0 }, "inboundId is required"},
		{"bad socksIp", func(in *Socks5Input) { in.SocksIP = "not-an-ip" }, "not a valid IP"},
		{"panel port", func(in *Socks5Input) { in.SocksPort = 3500 }, "system port"},
		{"subscription port", func(in *Socks5Input) { in.SocksPort = 2096 }, "system port"},
		{"local inbound port", func(in *Socks5Input) { in.SocksPort = 27150 }, "already used by a panel inbound"},
	}
	for _, tc := range cases {
		in := *valid
		tc.mut(&in)
		if err := svc.validateSocks5References(&in, 0); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", tc.name, tc.want, err)
		}
	}
	// A client that exists but is not attached to the inbound fails.
	otherID := testClient(t, db, "other@example.com", "bbbbbbbb-2222-4222-8222-222222222222")
	in := *valid
	in.ClientID = otherID
	if err := svc.validateSocks5References(&in, 0); err == nil || !strings.Contains(err.Error(), "not attached") {
		t.Errorf("unattached client: want 'not attached' error, got %v", err)
	}
	// A ghost client id fails.
	in.ClientID = 99999
	if err := svc.validateSocks5References(&in, 0); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("ghost client: want 'not found' error, got %v", err)
	}
}
