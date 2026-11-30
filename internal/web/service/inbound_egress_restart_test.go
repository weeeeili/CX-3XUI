package service

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

// The egress SOCKS outbound + routing rule live in the generated Xray config,
// which only a restart regenerates. The live-API push in Add/UpdateInbound
// replaces the inbound handler only, so an egress set/change must force a
// restart — otherwise the inbound keeps exiting directly (the GR/27296
// incident: the DB row said egress 2, the SOCKS5 test passed, but the config
// had no xr-egress rule at all).
func TestAddInboundWithEgressForcesRestart(t *testing.T) {
	setupConflictDB(t)
	fake := &fakeNodeRuntime{}
	useTestRuntimeManager(t).SetLocalRuntimeOverride(fake)

	svc := &InboundService{}
	inbound := &model.Inbound{
		Tag: "egress-create", Listen: "", Port: 26101, Protocol: model.VLESS,
		Enable: true, StreamSettings: `{"network":"tcp"}`, Settings: `{"clients":[]}`,
		XREgressServerID: 2,
	}
	created, needRestart, err := svc.AddInbound(inbound)
	if err != nil {
		t.Fatalf("AddInbound: %v", err)
	}
	// The live push must have run and succeeded: the restart flag may only
	// come from the egress, not from a failed runtime build.
	if got := fake.addInbound.Load(); got != 1 {
		t.Fatalf("fake runtime AddInbound calls = %d, want 1 (the live push must have run)", got)
	}
	if !needRestart {
		t.Fatal("creating an inbound with an egress set must force a restart, got needRestart=false")
	}
	var stored model.Inbound
	if err := database.GetDB().First(&stored, created.Id).Error; err != nil {
		t.Fatal(err)
	}
	if stored.XREgressServerID != 2 {
		t.Fatalf("stored xr_egress_server_id = %d, want 2", stored.XREgressServerID)
	}
}

// The same create without an egress keeps the old behaviour: live push only,
// no restart.
func TestAddInboundWithoutEgressKeepsLivePush(t *testing.T) {
	setupConflictDB(t)
	fake := &fakeNodeRuntime{}
	useTestRuntimeManager(t).SetLocalRuntimeOverride(fake)

	svc := &InboundService{}
	inbound := &model.Inbound{
		Tag: "egress-create-none", Listen: "", Port: 26102, Protocol: model.VLESS,
		Enable: true, StreamSettings: `{"network":"tcp"}`, Settings: `{"clients":[]}`,
	}
	if _, needRestart, err := svc.AddInbound(inbound); err != nil {
		t.Fatalf("AddInbound: %v", err)
	} else if needRestart {
		t.Fatal("creating an inbound without an egress must not force a restart")
	}
	if got := fake.addInbound.Load(); got != 1 {
		t.Fatalf("fake runtime AddInbound calls = %d, want 1", got)
	}
}

func TestUpdateInboundEgressChangeForcesRestart(t *testing.T) {
	setupConflictDB(t)
	fake := &fakeNodeRuntime{}
	useTestRuntimeManager(t).SetLocalRuntimeOverride(fake)

	svc := &InboundService{}
	seed := &model.Inbound{
		Tag: "egress-update", Listen: "", Port: 26103, Protocol: model.VLESS,
		Enable: true, StreamSettings: `{"network":"tcp"}`, Settings: `{"clients":[]}`,
	}
	if _, _, err := svc.AddInbound(seed); err != nil {
		t.Fatalf("seed AddInbound: %v", err)
	}

	// Set the exit (direct -> greencloud) and nothing else.
	seed.XREgressServerID = 2
	updated, needRestart, err := svc.UpdateInbound(seed)
	if err != nil {
		t.Fatalf("UpdateInbound: %v", err)
	}
	if !needRestart {
		t.Fatal("changing an inbound's egress must force a restart, got needRestart=false")
	}
	var stored model.Inbound
	if err := database.GetDB().First(&stored, updated.Id).Error; err != nil {
		t.Fatal(err)
	}
	if stored.XREgressServerID != 2 {
		t.Fatalf("stored xr_egress_server_id = %d, want 2", stored.XREgressServerID)
	}
}

// Clearing the exit (greencloud -> direct) is a change too: the stale rule
// must be regenerated away.
func TestUpdateInboundEgressClearedForcesRestart(t *testing.T) {
	setupConflictDB(t)
	useTestRuntimeManager(t).SetLocalRuntimeOverride(&fakeNodeRuntime{})

	svc := &InboundService{}
	seed := &model.Inbound{
		Tag: "egress-clear", Listen: "", Port: 26104, Protocol: model.VLESS,
		Enable: true, StreamSettings: `{"network":"tcp"}`, Settings: `{"clients":[]}`,
		XREgressServerID: 2,
	}
	if _, _, err := svc.AddInbound(seed); err != nil {
		t.Fatalf("seed AddInbound: %v", err)
	}

	seed.XREgressServerID = 0
	if _, needRestart, err := svc.UpdateInbound(seed); err != nil {
		t.Fatalf("UpdateInbound: %v", err)
	} else if !needRestart {
		t.Fatal("clearing an inbound's egress must force a restart, got needRestart=false")
	}
}

// An edit that leaves the egress untouched must not force a restart beyond
// what the live push already does.
func TestUpdateInboundWithoutEgressChangeKeepsLivePush(t *testing.T) {
	setupConflictDB(t)
	fake := &fakeNodeRuntime{}
	useTestRuntimeManager(t).SetLocalRuntimeOverride(fake)

	svc := &InboundService{}
	seed := &model.Inbound{
		Tag: "egress-unchanged", Listen: "", Port: 26105, Protocol: model.VLESS,
		Enable: true, StreamSettings: `{"network":"tcp"}`, Settings: `{"clients":[]}`,
		XREgressServerID: 2,
	}
	if _, _, err := svc.AddInbound(seed); err != nil {
		t.Fatalf("seed AddInbound: %v", err)
	}

	// Remark-only edit; egress stays 2.
	seed.Remark = "still via greencloud"
	if _, needRestart, err := svc.UpdateInbound(seed); err != nil {
		t.Fatalf("UpdateInbound: %v", err)
	} else if needRestart {
		t.Fatal("an update with no egress change must not force a restart, got needRestart=true")
	}
	if got := fake.delInbound.Load() + fake.addInbound.Load(); got == 0 {
		t.Fatal("the live push must still have run for the unchanged-egress update")
	}
}
