package xrpanel

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

// TestReleaseDeletedInboundPort covers the delete path: a deleted
// inbound's port leaves the reserved list on every server it was
// reserved on, unless something else still needs it there.
func TestReleaseDeletedInboundPort(t *testing.T) {
	newDB := func(t *testing.T) (*Service, XRServer, XRServer) {
		t.Helper()
		db := testServiceDB(t)
		zoro := testServerWithCreds(t, db, "zoro", "72.249.207.160", 11809)
		greencloud := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
		return NewService(db), zoro, greencloud
	}
	reserved := func(t *testing.T, svc *Service, id int) string {
		t.Helper()
		srv, err := svc.GetServer(id)
		if err != nil {
			t.Fatalf("GetServer %d: %v", id, err)
		}
		return srv.ReservedPorts
	}

	t.Run("local inbound port released on the binding relay", func(t *testing.T) {
		svc, zoro, greencloud := newDB(t)
		if err := svc.DB.Create(&XRRelayBinding{RelayID: zoro.Id, LandingID: greencloud.Id, Status: StatusDeployed}).Error; err != nil {
			t.Fatalf("create binding: %v", err)
		}
		if _, err := svc.ReserveInboundPort(zoro.Id, 27150); err != nil {
			t.Fatalf("reserve: %v", err)
		}
		testInboundRow(t, svc.DB, 4, 27150, model.VMESS, "{}")
		changed, err := svc.ReleaseDeletedInboundPort(4, 27150, 0)
		if err != nil {
			t.Fatalf("release: %v", err)
		}
		if len(changed) != 1 || changed[0] != zoro.Id {
			t.Fatalf("changed = %v, want [%d]", changed, zoro.Id)
		}
		if got := reserved(t, svc, zoro.Id); got != "" {
			t.Fatalf("reserved after release = %q, want empty", got)
		}
	})

	t.Run("kept while another local inbound uses the port", func(t *testing.T) {
		svc, zoro, greencloud := newDB(t)
		if err := svc.DB.Create(&XRRelayBinding{RelayID: zoro.Id, LandingID: greencloud.Id, Status: StatusDeployed}).Error; err != nil {
			t.Fatalf("create binding: %v", err)
		}
		if _, err := svc.ReserveInboundPort(zoro.Id, 27150); err != nil {
			t.Fatalf("reserve: %v", err)
		}
		testInboundRow(t, svc.DB, 4, 27150, model.VMESS, "{}")
		testInboundRow(t, svc.DB, 5, 27150, model.VLESS, "{}")
		changed, err := svc.ReleaseDeletedInboundPort(4, 27150, 0)
		if err != nil {
			t.Fatalf("release: %v", err)
		}
		if len(changed) != 0 {
			t.Fatalf("changed = %v, want none (inbound 5 still uses 27150)", changed)
		}
		if got := reserved(t, svc, zoro.Id); got != "27150" {
			t.Fatalf("reserved after release = %q, want %q", got, "27150")
		}
	})

	t.Run("remote inbound port released on its target only", func(t *testing.T) {
		svc, zoro, greencloud := newDB(t)
		if _, err := svc.ReserveInboundPort(greencloud.Id, 21858); err != nil {
			t.Fatalf("reserve on target: %v", err)
		}
		if _, err := svc.ReserveInboundPort(zoro.Id, 21858); err != nil {
			t.Fatalf("reserve on relay: %v", err)
		}
		testInboundRow(t, svc.DB, 7, 21858, model.VMESS, "{}")
		if err := svc.DB.Create(&XRRemoteInbound{InboundId: 7, ServerId: greencloud.Id, Status: StatusDeployed}).Error; err != nil {
			t.Fatalf("create remote row: %v", err)
		}
		changed, err := svc.ReleaseDeletedInboundPort(7, 21858, greencloud.Id)
		if err != nil {
			t.Fatalf("release: %v", err)
		}
		if len(changed) != 1 || changed[0] != greencloud.Id {
			t.Fatalf("changed = %v, want [%d]", changed, greencloud.Id)
		}
		if got := reserved(t, svc, greencloud.Id); got != "" {
			t.Fatalf("target reserved after release = %q, want empty", got)
		}
		if got := reserved(t, svc, zoro.Id); got != "21858" {
			t.Fatalf("relay reserved after release = %q, want %q (untouched)", got, "21858")
		}
	})

	t.Run("kept while a single-port rule listens on it", func(t *testing.T) {
		svc, zoro, greencloud := newDB(t)
		if err := svc.DB.Create(&XRRelayBinding{RelayID: zoro.Id, LandingID: greencloud.Id, Status: StatusDeployed}).Error; err != nil {
			t.Fatalf("create binding: %v", err)
		}
		if err := svc.DB.Create(&XRRelayRule{RelayID: zoro.Id, LandingID: greencloud.Id, ListenPort: 32865, TargetPort: 59596}).Error; err != nil {
			t.Fatalf("create rule: %v", err)
		}
		if _, err := svc.ReserveInboundPort(zoro.Id, 32865); err != nil {
			t.Fatalf("reserve: %v", err)
		}
		testInboundRow(t, svc.DB, 4, 32865, model.VMESS, "{}")
		changed, err := svc.ReleaseDeletedInboundPort(4, 32865, 0)
		if err != nil {
			t.Fatalf("release: %v", err)
		}
		if len(changed) != 0 {
			t.Fatalf("changed = %v, want none (rule listens on 32865)", changed)
		}
	})

	t.Run("kept while a SOCKS5 entry uses it", func(t *testing.T) {
		svc, zoro, greencloud := newDB(t)
		if err := svc.DB.Create(&XRRelayBinding{RelayID: zoro.Id, LandingID: greencloud.Id, Status: StatusDeployed}).Error; err != nil {
			t.Fatalf("create binding: %v", err)
		}
		if err := svc.DB.Create(&XRSocks5Relay{RelayID: zoro.Id, SocksPort: 25235}).Error; err != nil {
			t.Fatalf("create socks5: %v", err)
		}
		if _, err := svc.ReserveInboundPort(zoro.Id, 25235); err != nil {
			t.Fatalf("reserve: %v", err)
		}
		testInboundRow(t, svc.DB, 4, 25235, model.VMESS, "{}")
		changed, err := svc.ReleaseDeletedInboundPort(4, 25235, 0)
		if err != nil {
			t.Fatalf("release: %v", err)
		}
		if len(changed) != 0 {
			t.Fatalf("changed = %v, want none (SOCKS5 uses 25235)", changed)
		}
	})

	t.Run("system port is never released", func(t *testing.T) {
		svc, zoro, greencloud := newDB(t)
		if _, err := svc.ReserveInboundPort(zoro.Id, 3500); err == nil {
			t.Fatal("reserving the panel port must fail")
		}
		// Even if the stored list somehow contains it, release keeps it.
		if err := svc.DB.Create(&XRRelayBinding{RelayID: zoro.Id, LandingID: greencloud.Id, Status: StatusDeployed}).Error; err != nil {
			t.Fatalf("create binding: %v", err)
		}
		if err := svc.DB.Model(&XRServer{}).Where("id = ?", zoro.Id).Update("reserved_ports", "3500,27150").Error; err != nil {
			t.Fatalf("seed reserved: %v", err)
		}
		testInboundRow(t, svc.DB, 4, 3500, model.VMESS, "{}")
		if _, err := svc.ReleaseDeletedInboundPort(4, 3500, 0); err != nil {
			t.Fatalf("release: %v", err)
		}
		if got := reserved(t, svc, zoro.Id); got != "3500,27150" {
			t.Fatalf("reserved after release = %q, want %q", got, "3500,27150")
		}
	})
}

func TestReleaseInboundPort(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	zoro := testServerWithCreds(t, db, "zoro", "72.249.207.160", 11809)
	if _, err := svc.ReserveInboundPort(zoro.Id, 27150); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	changed, err := svc.ReleaseInboundPort(zoro.Id, 27150)
	if err != nil || !changed {
		t.Fatalf("release = %v, %v, want changed=true", changed, err)
	}
	changed, err = svc.ReleaseInboundPort(zoro.Id, 27150)
	if err != nil || changed {
		t.Fatalf("second release = %v, %v, want changed=false", changed, err)
	}
	if _, err := svc.ReleaseInboundPort(zoro.Id, 0); err == nil {
		t.Fatal("out-of-range port must fail")
	}
}

// TestRemoteDeployHasClients mirrors the deploy gate: client protocols
// need a client in settings or an enabled panel client; Hysteria and
// the rest never block on clients.
func TestRemoteDeployHasClients(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	link := func(clientID, inboundID int) {
		t.Helper()
		if err := db.Create(&model.ClientInbound{ClientId: clientID, InboundId: inboundID}).Error; err != nil {
			t.Fatalf("link client: %v", err)
		}
	}

	testInboundRow(t, db, 1, 27150, model.VMESS, `{"clients":[]}`)
	if got, err := svc.RemoteDeployHasClients(1); err != nil || got {
		t.Fatalf("empty vmess = %v, %v, want false", got, err)
	}
	testInboundRow(t, db, 2, 27151, model.VMESS, `{"clients":[{"id":"u1","email":"a@x.com"}]}`)
	if got, err := svc.RemoteDeployHasClients(2); err != nil || !got {
		t.Fatalf("settings clients = %v, %v, want true", got, err)
	}
	testInboundRow(t, db, 3, 27152, model.VLESS, `{"clients":[]}`)
	cid := testClient(t, db, "b@x.com", "u2")
	link(cid, 3)
	if got, err := svc.RemoteDeployHasClients(3); err != nil || !got {
		t.Fatalf("enabled DB client = %v, %v, want true", got, err)
	}
	// A disabled DB client does not count. (ClientRecord.Enable has a
	// `default:true` tag, so a plain Create with false would be
	// overwritten by the default — disable it with an explicit Update,
	// the way the panel does.)
	testInboundRow(t, db, 4, 27153, model.Trojan, `{"clients":[]}`)
	disabled := model.ClientRecord{Email: "c@x.com", UUID: "u3", Enable: true}
	if err := db.Create(&disabled).Error; err != nil {
		t.Fatalf("create disabled client: %v", err)
	}
	if err := db.Model(&model.ClientRecord{}).Where("id = ?", disabled.Id).Update("enable", false).Error; err != nil {
		t.Fatalf("disable client: %v", err)
	}
	link(disabled.Id, 4)
	if got, err := svc.RemoteDeployHasClients(4); err != nil || got {
		t.Fatalf("disabled DB client = %v, %v, want false", got, err)
	}
	// Hysteria never blocks on clients.
	testInboundRow(t, db, 5, 27154, model.Hysteria, `{}`)
	if got, err := svc.RemoteDeployHasClients(5); err != nil || !got {
		t.Fatalf("hysteria = %v, %v, want true", got, err)
	}
	// Non-client protocols (e.g. wireguard) never block either.
	testInboundRow(t, db, 6, 27155, model.WireGuard, `{}`)
	if got, err := svc.RemoteDeployHasClients(6); err != nil || !got {
		t.Fatalf("wireguard = %v, %v, want true", got, err)
	}
	if _, err := svc.RemoteDeployHasClients(999); err == nil {
		t.Fatal("missing inbound must fail")
	}
}

func TestRecordRemoteInboundStatus(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	testInboundRow(t, db, 7, 21858, model.VMESS, "{}")
	if err := svc.RecordRemoteInboundStatus(7, 2, StatusPending, ""); err != nil {
		t.Fatalf("record pending: %v", err)
	}
	row, err := svc.GetRemoteInbound(7)
	if err != nil {
		t.Fatalf("get row: %v", err)
	}
	if row.Status != StatusPending || row.ServerId != 2 {
		t.Fatalf("row = %+v, want pending on server 2", row)
	}
	// Recording again overwrites the same row instead of duplicating it.
	if err := svc.RecordRemoteInboundStatus(7, 2, StatusFailed, "boom"); err != nil {
		t.Fatalf("record failed: %v", err)
	}
	row, err = svc.GetRemoteInbound(7)
	if err != nil {
		t.Fatalf("get row: %v", err)
	}
	if row.Status != StatusFailed || row.Log != "boom" {
		t.Fatalf("row = %+v, want failed with log", row)
	}
	var n int64
	if err := db.Model(&XRRemoteInbound{}).Where("inbound_id = ?", 7).Count(&n).Error; err != nil || n != 1 {
		t.Fatalf("rows for inbound 7 = %d, want 1", n)
	}
}
