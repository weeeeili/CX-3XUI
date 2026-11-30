package xrpanel

import (
	"context"
	"sort"
	"sync"
	"testing"
	"time"

	"gorm.io/gorm"
)

// Auto-refresh after a new local inbound: the scheduler must trigger
// for deployed bindings, skip everything else, and merge a burst of
// triggers into one run.

type refreshRecorder struct {
	mu    sync.Mutex
	calls [][]int
}

func (r *refreshRecorder) refresh(_ context.Context, _ *gorm.DB, ids []int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := append([]int(nil), ids...)
	sort.Ints(cp)
	r.calls = append(r.calls, cp)
}

func (r *refreshRecorder) waitForCalls(t *testing.T, n int) [][]int {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		got := len(r.calls)
		r.mu.Unlock()
		if got >= n {
			r.mu.Lock()
			defer r.mu.Unlock()
			return append([][]int(nil), r.calls...)
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t.Fatalf("timed out waiting for %d refresh calls, got %d: %+v", n, len(r.calls), r.calls)
	return nil
}

func refreshTestBinding(t *testing.T, db *gorm.DB, relayID, landingID int, status string) *XRRelayBinding {
	t.Helper()
	b := &XRRelayBinding{
		LandingID: landingID, RelayID: relayID,
		Status:       status,
		TunnelSubnet: "10.99.0.0/30",
		WGPort:       51820,
	}
	if err := db.Create(b).Error; err != nil {
		t.Fatalf("create binding: %v", err)
	}
	return b
}

func TestDeployedBindingIDs(t *testing.T) {
	db := testServiceDB(t)
	relay := testServerWithCreds(t, db, "zoro", "72.249.207.160", 11809)
	landing := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
	deployed := refreshTestBinding(t, db, relay.Id, landing.Id, StatusDeployed)
	refreshTestBinding(t, db, relay.Id, landing.Id, StatusPending)
	refreshTestBinding(t, db, relay.Id, landing.Id, StatusFailed)

	ids := deployedBindingIDs(db)
	if len(ids) != 1 || ids[0] != deployed.Id {
		t.Fatalf("deployedBindingIDs = %v, want [%d]", ids, deployed.Id)
	}
}

func TestSchedulerMergesRapidTriggersIntoOneRun(t *testing.T) {
	db := testServiceDB(t)
	relay := testServerWithCreds(t, db, "zoro", "72.249.207.160", 11809)
	landing := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
	b := refreshTestBinding(t, db, relay.Id, landing.Id, StatusDeployed)

	rec := &refreshRecorder{}
	sched := NewBindingRefreshScheduler(30*time.Millisecond, rec.refresh)

	sched.Schedule(db)
	sched.Schedule(db)
	sched.Schedule(db)
	calls := rec.waitForCalls(t, 1)
	if len(calls) != 1 {
		t.Fatalf("burst of 3 triggers must produce exactly 1 refresh run, got %d: %+v", len(calls), calls)
	}
	if len(calls[0]) != 1 || calls[0][0] != b.Id {
		t.Fatalf("refresh run = %v, want [%d]", calls[0], b.Id)
	}
	// A later trigger starts a new run.
	sched.Schedule(db)
	calls = rec.waitForCalls(t, 2)
	if len(calls) != 2 {
		t.Fatalf("second trigger must start a second run, got %d calls", len(calls))
	}
}

func TestSchedulerRefreshesEveryDeployedBinding(t *testing.T) {
	db := testServiceDB(t)
	relay := testServerWithCreds(t, db, "zoro", "72.249.207.160", 11809)
	landing := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
	b1 := refreshTestBinding(t, db, relay.Id, landing.Id, StatusDeployed)
	b2 := refreshTestBinding(t, db, relay.Id, landing.Id, StatusDeployed)

	rec := &refreshRecorder{}
	sched := NewBindingRefreshScheduler(20*time.Millisecond, rec.refresh)
	sched.Schedule(db)
	calls := rec.waitForCalls(t, 1)
	if len(calls[0]) != 2 {
		t.Fatalf("refresh run = %v, want both bindings [%d %d]", calls[0], b1.Id, b2.Id)
	}
}

func TestSchedulerSkipsWhenNothingDeployed(t *testing.T) {
	db := testServiceDB(t)
	relay := testServerWithCreds(t, db, "zoro", "72.249.207.160", 11809)
	landing := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
	refreshTestBinding(t, db, relay.Id, landing.Id, StatusPending)

	rec := &refreshRecorder{}
	sched := NewBindingRefreshScheduler(20*time.Millisecond, rec.refresh)
	sched.Schedule(db)
	time.Sleep(150 * time.Millisecond)
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.calls) != 0 {
		t.Fatalf("no deployed binding must mean no refresh, got %d calls", len(rec.calls))
	}
}

func TestSchedulerSkipsNilDB(t *testing.T) {
	rec := &refreshRecorder{}
	sched := NewBindingRefreshScheduler(10*time.Millisecond, rec.refresh)
	sched.Schedule(nil) // must not panic
	time.Sleep(50 * time.Millisecond)
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.calls) != 0 {
		t.Fatalf("nil db must mean no refresh, got %d calls", len(rec.calls))
	}
}
