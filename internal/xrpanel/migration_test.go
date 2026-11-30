package xrpanel

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"

	"gorm.io/gorm"
)

// Centralized-Xray migration: a remote inbound moves back to the
// panel host's Xray in place (same row, ID, port, clients), the
// remote row is kept as "migrated" for rollback, and the binding
// switches to pure tunnel only when no remote inbounds remain.

// scriptFakeSSHRunner answers by script content: the unit check, the
// core probe, the relay/landing WG scripts, and the remote inbound
// deploy script each get their own canned output.
type scriptFakeSSHRunner struct {
	scripts    []string
	unitActive bool
}

func (f *scriptFakeSSHRunner) Run(_ context.Context, _ *XRServer, script string) (string, error) {
	f.scripts = append(f.scripts, script)
	switch {
	case strings.Contains(script, "systemctl is-active --quiet xrpanel-inbound-"):
		if f.unitActive {
			return "UNIT_ACTIVE\n", nil
		}
		return "UNIT_MISSING\n", nil
	case strings.Contains(script, "XR_BIN="):
		return "XR_BIN=/usr/local/x-ui/bin/xray-linux-amd64\n", nil
	case strings.Contains(script, "Address = 10.99.0.1"):
		return "RELAY_WG_UP\nTUNNEL_DNAT_ABSENT\nTUNNEL_MASQ_ABSENT\nTUNNEL_WG_OK\n", nil
	case strings.Contains(script, "Address = 10.99.0.2"):
		return "LANDING_WG_UP\nTUNNEL_ROUTE_RESTORED\n", nil
	case strings.Contains(script, "xrpanel-inbound-"):
		return "REMOTE_INBOUND_DEPLOYED port=21858 core=xray\n", nil
	default:
		return "", nil
	}
}

func migrationTestSetup(t *testing.T) (*Service, XRServer, XRServer, *scriptFakeSSHRunner, *int) {
	t.Helper()
	svc, relay, landing := egressTestSetup(t)
	// Deployed whole-mode binding from the panel host to the landing.
	if err := svc.DB.Create(&XRRelayBinding{RelayID: relay.Id, LandingID: landing.Id, Status: StatusDeployed, WGPort: 51820}).Error; err != nil {
		t.Fatalf("create binding: %v", err)
	}
	// Deployed egress on the landing.
	eg := egressTestAdd(t, svc, landing.Id)
	egressTestDeploy(t, svc, eg)
	// Inbound 2 with one client, deployed remotely on the landing.
	clientID := testClient(t, svc.DB, "hk1@example.com", "258b5a10-a4cd-4799-8995-b4347cabba8f")
	testInboundRow(t, svc.DB, 2, 21858, model.VMESS, `{"clients":[]}`)
	if err := svc.DB.Create(&model.ClientInbound{ClientId: clientID, InboundId: 2}).Error; err != nil {
		t.Fatalf("link client to inbound: %v", err)
	}
	if err := svc.DB.Create(&XRRemoteInbound{InboundId: 2, ServerId: landing.Id, Status: StatusDeployed, Core: "xray"}).Error; err != nil {
		t.Fatalf("create remote row: %v", err)
	}
	fake := &scriptFakeSSHRunner{unitActive: true}
	svc.Deployer.SSH = fake
	svc.LocalRunner = func(_ context.Context, _ string) (string, error) {
		return "SOCKS5_TCP_OK latency_ms=3\nSOCKS5_HANDSHAKE_OK\nSOCKS5_TEST_OK latency_ms=3\n", nil
	}
	reloads := 0
	svc.XrayReloader = func() error { reloads++; return nil }
	return svc, relay, landing, fake, &reloads
}

func TestMigrateInboundFlipsRowAndReloads(t *testing.T) {
	svc, _, landing, _, reloads := migrationTestSetup(t)
	res, err := svc.MigrateInbound(context.Background(), 2, landing.Id)
	if err != nil {
		t.Fatalf("MigrateInbound: %v", err)
	}
	var ib model.Inbound
	if err := svc.DB.First(&ib, 2).Error; err != nil {
		t.Fatalf("load inbound: %v", err)
	}
	if ib.XREgressServerID != landing.Id {
		t.Fatalf("inbound egress = %d, want %d", ib.XREgressServerID, landing.Id)
	}
	if ib.Port != 21858 || ib.Protocol != model.VMESS {
		t.Fatalf("migration must keep port/protocol: %+v", ib)
	}
	remote, err := svc.GetRemoteInbound(2)
	if err != nil {
		t.Fatalf("load remote row: %v", err)
	}
	if remote.Status != StatusMigrated {
		t.Fatalf("remote row status = %q, want migrated (kept as rollback record)", remote.Status)
	}
	if remote.ServerId != landing.Id {
		t.Fatalf("remote row server = %d, want %d", remote.ServerId, landing.Id)
	}
	if *reloads != 1 {
		t.Fatalf("Xray must be reloaded exactly once, got %d", *reloads)
	}
	if len(res.Steps) == 0 || len(res.Checks) == 0 {
		t.Fatalf("migration result must carry steps and verification checks: %+v", res)
	}
	if !strings.Contains(res.Log, "still running") {
		t.Fatalf("migration log must say the old unit stays as the rollback: %s", res.Log)
	}
}

func TestMigrateInboundPreconditions(t *testing.T) {
	t.Run("not a remote inbound", func(t *testing.T) {
		svc, _, landing, _, _ := migrationTestSetup(t)
		testInboundRow(t, svc.DB, 9, 30000, model.VMESS, `{"clients":[]}`)
		if _, err := svc.MigrateInbound(context.Background(), 9, landing.Id); err == nil || !strings.Contains(err.Error(), "not a remote inbound") {
			t.Fatalf("migrating a local inbound must fail with 'not a remote inbound', got: %v", err)
		}
	})
	t.Run("no egress on the server", func(t *testing.T) {
		svc, _, landing, _, _ := migrationTestSetup(t)
		if err := svc.DB.Delete(&XREgress{}, 1).Error; err != nil {
			t.Fatalf("delete egress: %v", err)
		}
		if _, err := svc.MigrateInbound(context.Background(), 2, landing.Id); err == nil || !strings.Contains(err.Error(), "no egress") {
			t.Fatalf("migrating without an egress must fail with 'no egress', got: %v", err)
		}
	})
	t.Run("egress not deployed", func(t *testing.T) {
		svc, _, landing, _, _ := migrationTestSetup(t)
		if err := svc.DB.Model(&XREgress{}).Where("server_id = ?", landing.Id).Update("status", StatusPending).Error; err != nil {
			t.Fatalf("mark egress pending: %v", err)
		}
		if _, err := svc.MigrateInbound(context.Background(), 2, landing.Id); err == nil || !strings.Contains(err.Error(), "not deployed") {
			t.Fatalf("migrating with a pending egress must fail with 'not deployed', got: %v", err)
		}
	})
	t.Run("no deployed binding", func(t *testing.T) {
		svc, _, landing, _, _ := migrationTestSetup(t)
		if err := svc.DB.Model(&XRRelayBinding{}).Where("landing_id = ?", landing.Id).Update("status", StatusPending).Error; err != nil {
			t.Fatalf("mark binding pending: %v", err)
		}
		if _, err := svc.MigrateInbound(context.Background(), 2, landing.Id); err == nil || !strings.Contains(err.Error(), "no deployed binding") {
			t.Fatalf("migrating without a deployed binding must fail with 'no deployed binding', got: %v", err)
		}
	})
	t.Run("probe fails, nothing changes", func(t *testing.T) {
		svc, _, landing, _, reloads := migrationTestSetup(t)
		svc.LocalRunner = func(_ context.Context, _ string) (string, error) {
			return "ERROR: egress SOCKS5 10.99.0.2:1080 is not reachable\n", errors.New("probe failed")
		}
		if _, err := svc.MigrateInbound(context.Background(), 2, landing.Id); err == nil || !strings.Contains(err.Error(), "probe") {
			t.Fatalf("a failed probe must fail the migration with a probe error, got: %v", err)
		}
		remote, _ := svc.GetRemoteInbound(2)
		if remote.Status != StatusDeployed {
			t.Fatalf("a failed probe must leave the remote row deployed, got %q", remote.Status)
		}
		var ib model.Inbound
		_ = svc.DB.First(&ib, 2).Error
		if ib.XREgressServerID != 0 {
			t.Fatalf("a failed probe must leave the inbound egress at 0, got %d", ib.XREgressServerID)
		}
		if *reloads != 0 {
			t.Fatalf("a failed probe must not reload Xray, got %d", *reloads)
		}
	})
}

func TestMigrateInboundReloadFailureRollsBack(t *testing.T) {
	svc, _, landing, _, reloads := migrationTestSetup(t)
	svc.XrayReloader = func() error { *reloads++; return errors.New("xray config invalid") }
	if _, err := svc.MigrateInbound(context.Background(), 2, landing.Id); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("a failed reload must roll the migration back, got: %v", err)
	}
	remote, _ := svc.GetRemoteInbound(2)
	if remote.Status != StatusDeployed {
		t.Fatalf("after a rolled-back migration the remote row must be deployed again, got %q", remote.Status)
	}
	var ib model.Inbound
	_ = svc.DB.First(&ib, 2).Error
	if ib.XREgressServerID != 0 {
		t.Fatalf("after a rolled-back migration the inbound egress must be 0, got %d", ib.XREgressServerID)
	}
	if *reloads != 1 {
		t.Fatalf("the reload must have been attempted once, got %d", *reloads)
	}
}

func TestRollbackInboundRestoresRemote(t *testing.T) {
	svc, _, landing, _, reloads := migrationTestSetup(t)
	if _, err := svc.MigrateInbound(context.Background(), 2, landing.Id); err != nil {
		t.Fatalf("MigrateInbound: %v", err)
	}
	res, err := svc.RollbackInbound(context.Background(), 2)
	if err != nil {
		t.Fatalf("RollbackInbound: %v", err)
	}
	remote, _ := svc.GetRemoteInbound(2)
	if remote.Status != StatusDeployed {
		t.Fatalf("after rollback the remote row must be deployed again, got %q", remote.Status)
	}
	var ib model.Inbound
	_ = svc.DB.First(&ib, 2).Error
	if ib.XREgressServerID != 0 {
		t.Fatalf("after rollback the inbound egress must be 0, got %d", ib.XREgressServerID)
	}
	if *reloads != 2 {
		t.Fatalf("migrate + rollback must reload Xray twice, got %d", *reloads)
	}
	if len(res.Steps) == 0 {
		t.Fatalf("rollback result must carry steps: %+v", res)
	}
	// Rolling back twice is an error: it is not migrated any more.
	if _, err := svc.RollbackInbound(context.Background(), 2); err == nil || !strings.Contains(err.Error(), "not migrated") {
		t.Fatalf("a second rollback must fail with 'not migrated', got: %v", err)
	}
}

func TestRollbackInboundRedeploysWhenUnitGone(t *testing.T) {
	svc, _, landing, fake, _ := migrationTestSetup(t)
	if _, err := svc.MigrateInbound(context.Background(), 2, landing.Id); err != nil {
		t.Fatalf("MigrateInbound: %v", err)
	}
	fake.unitActive = false
	res, err := svc.RollbackInbound(context.Background(), 2)
	if err != nil {
		t.Fatalf("RollbackInbound with a missing unit: %v", err)
	}
	if !strings.Contains(res.Log, "re-deploying") {
		t.Fatalf("rollback must say it re-deployed the unit: %s", res.Log)
	}
	remote, _ := svc.GetRemoteInbound(2)
	if remote.Status != StatusDeployed {
		t.Fatalf("after re-deploy the remote row must be deployed, got %q", remote.Status)
	}
	var ib model.Inbound
	_ = svc.DB.First(&ib, 2).Error
	if ib.XREgressServerID != 0 {
		t.Fatalf("after rollback the inbound egress must be 0, got %d", ib.XREgressServerID)
	}
}

func TestCleanupMigratedInboundRemovesUnit(t *testing.T) {
	svc, _, landing, fake, _ := migrationTestSetup(t)
	if _, err := svc.MigrateInbound(context.Background(), 2, landing.Id); err != nil {
		t.Fatalf("MigrateInbound: %v", err)
	}
	res, err := svc.CleanupMigratedInbound(context.Background(), landing.Id, 2)
	if err != nil {
		t.Fatalf("CleanupMigratedInbound: %v", err)
	}
	if _, err := svc.GetRemoteInbound(2); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("cleanup must delete the tracking row, got: %v", err)
	}
	ranCancel := false
	for _, s := range fake.scripts {
		if strings.Contains(s, "xrpanel-inbound-2") && strings.Contains(s, "systemctl disable") {
			ranCancel = true
		}
	}
	if !ranCancel {
		t.Fatalf("cleanup must run the remote cancel script on the target, ran: %v", fake.scripts)
	}
	if !strings.Contains(strings.Join(res.Steps, "\n"), "cannot be rolled back") {
		t.Fatalf("cleanup result must say rollback is gone: %+v", res)
	}
	// Cleanup of a non-migrated inbound is an error.
	if _, err := svc.CleanupMigratedInbound(context.Background(), landing.Id, 2); err == nil || !strings.Contains(err.Error(), "no remote row") {
		t.Fatalf("cleaning up twice must fail with 'no remote row', got: %v", err)
	}
}

func TestSetBindingModeRefusesWithRemainingRemote(t *testing.T) {
	svc, _, landing, _, _ := migrationTestSetup(t)
	var b XRRelayBinding
	if err := svc.DB.Where("landing_id = ?", landing.Id).First(&b).Error; err != nil {
		t.Fatalf("load binding: %v", err)
	}
	if _, err := svc.SetBindingMode(context.Background(), b.Id, BindingModeTunnel); err == nil || !strings.Contains(err.Error(), "still run on the landing") {
		t.Fatalf("switching to tunnel with a deployed remote inbound must fail, got: %v", err)
	}
	var after XRRelayBinding
	_ = svc.DB.First(&after, b.Id).Error
	if after.Mode == BindingModeTunnel {
		t.Fatalf("a refused switch must not change the stored mode")
	}
}

func TestSetBindingModeTunnelRedeploys(t *testing.T) {
	svc, _, landing, fake, _ := migrationTestSetup(t)
	// Migrate the only remote inbound first, so nothing remains.
	if _, err := svc.MigrateInbound(context.Background(), 2, landing.Id); err != nil {
		t.Fatalf("MigrateInbound: %v", err)
	}
	var b XRRelayBinding
	if err := svc.DB.Where("landing_id = ?", landing.Id).First(&b).Error; err != nil {
		t.Fatalf("load binding: %v", err)
	}
	row, err := svc.SetBindingMode(context.Background(), b.Id, BindingModeTunnel)
	if err != nil {
		t.Fatalf("SetBindingMode: %v", err)
	}
	if row.Mode != BindingModeTunnel {
		t.Fatalf("mode = %q, want tunnel", row.Mode)
	}
	if row.Status != StatusDeployed {
		t.Fatalf("status = %q, want deployed", row.Status)
	}
	// The redeploy must have run the tunnel-mode scripts (both steps).
	ranRelay, ranLanding := false, false
	for _, s := range fake.scripts {
		if strings.Contains(s, "Address = 10.99.0.1") {
			ranRelay = true
			if strings.Contains(s, "DNAT --to-destination") {
				t.Fatalf("tunnel-mode relay deploy must not DNAT")
			}
		}
		if strings.Contains(s, "Address = 10.99.0.2") {
			ranLanding = true
			if strings.Contains(s, "PostUp = ip rule add from") {
				t.Fatalf("tunnel-mode landing deploy must not add table-200 rules")
			}
		}
	}
	if !ranRelay || !ranLanding {
		t.Fatalf("both deploy steps must run, relay=%v landing=%v", ranRelay, ranLanding)
	}
}

func TestSetBindingModeTunnelFailsWithoutMarkers(t *testing.T) {
	svc, _, landing, _, _ := migrationTestSetup(t)
	if _, err := svc.MigrateInbound(context.Background(), 2, landing.Id); err != nil {
		t.Fatalf("MigrateInbound: %v", err)
	}
	// A deploy that reports no tunnel markers must fail the switch.
	svc.Deployer.SSH = &fakeSSHRunner{output: "RELAY_WG_UP\nLANDING_WG_UP\n"}
	var b XRRelayBinding
	if err := svc.DB.Where("landing_id = ?", landing.Id).First(&b).Error; err != nil {
		t.Fatalf("load binding: %v", err)
	}
	if _, err := svc.SetBindingMode(context.Background(), b.Id, BindingModeTunnel); err == nil || !strings.Contains(err.Error(), "TUNNEL_DNAT_ABSENT") {
		t.Fatalf("a deploy without tunnel markers must fail with TUNNEL_DNAT_ABSENT, got: %v", err)
	}
	var after XRRelayBinding
	_ = svc.DB.First(&after, b.Id).Error
	if after.Status != StatusFailed {
		t.Fatalf("a failed switch must mark the binding failed, got %q", after.Status)
	}
}

func TestDeployedBindingIDsSkipsTunnelMode(t *testing.T) {
	db := testServiceDB(t)
	relay := testServerWithCreds(t, db, "zoro", "127.0.0.1", 11809)
	landing := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
	whole := &XRRelayBinding{RelayID: relay.Id, LandingID: landing.Id, Status: StatusDeployed, Mode: BindingModeWhole}
	tunnel := &XRRelayBinding{RelayID: relay.Id, LandingID: landing.Id, Status: StatusDeployed, Mode: BindingModeTunnel}
	pending := &XRRelayBinding{RelayID: relay.Id, LandingID: landing.Id, Status: StatusPending, Mode: BindingModeWhole}
	for _, b := range []*XRRelayBinding{whole, tunnel, pending} {
		if err := db.Create(b).Error; err != nil {
			t.Fatalf("create binding: %v", err)
		}
	}
	ids := deployedBindingIDs(db)
	if len(ids) != 1 || ids[0] != whole.Id {
		t.Fatalf("deployedBindingIDs = %v, want only the whole-mode deployed binding %d", ids, whole.Id)
	}
}

func TestDeployRemoteInboundRefusesMigrated(t *testing.T) {
	svc, _, landing, _, _ := migrationTestSetup(t)
	if _, err := svc.MigrateInbound(context.Background(), 2, landing.Id); err != nil {
		t.Fatalf("MigrateInbound: %v", err)
	}
	if _, err := svc.DeployRemoteInbound(context.Background(), 2, landing.Id); err == nil || !strings.Contains(err.Error(), "roll it back first") {
		t.Fatalf("re-deploying a migrated inbound must fail with 'roll it back first', got: %v", err)
	}
}
