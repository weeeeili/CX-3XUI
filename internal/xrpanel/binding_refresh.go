// Auto-refresh of whole-server bindings after a local inbound is
// created.
//
// Background: a new local inbound's port is reserved on the deployed
// bindings' relays before the row is created, but the live DNAT rules
// on the relay only pick the new reserved port up when the binding is
// re-deployed ("更新绑定"). The operator used to have to click that
// button by hand after every new inbound. The inbound controller now
// schedules a refresh instead, and this scheduler runs it.
//
// The refresh runs in the background (never on the inbound-create
// request path) and is debounced: rapid successive creates merge into
// a single refresh run a short delay after the last one, so creating
// several inbounds in a row does not bounce the tunnel once per
// inbound. A failure is visible, never silent: UpdateBindingDeploy
// records status failed + the full log on the binding row itself, and
// the failure is also logged here.

package xrpanel

import (
	"context"
	"log"
	"sync"
	"time"

	"gorm.io/gorm"
)

// bindingRefreshDelay is how long the scheduler waits after the last
// trigger before running the refresh, so a burst of inbound creates
// merges into one run.
const bindingRefreshDelay = 5 * time.Second

// bindingRefreshTimeout bounds one refresh run (a binding deploy is
// two SSH steps; it should finish well inside this).
const bindingRefreshTimeout = 10 * time.Minute

// BindingRefreshScheduler debounces binding refreshes. It is safe for
// concurrent use; the refresh function runs serialized, never twice at
// once.
type BindingRefreshScheduler struct {
	mu      sync.Mutex
	timer   *time.Timer
	pending map[int]struct{}
	db      *gorm.DB

	runMu   sync.Mutex
	delay   time.Duration
	refresh func(ctx context.Context, db *gorm.DB, bindingIDs []int)
}

// NewBindingRefreshScheduler builds a scheduler. refresh is invoked
// (serialized, in the background) with the collected binding ids.
func NewBindingRefreshScheduler(delay time.Duration, refresh func(ctx context.Context, db *gorm.DB, bindingIDs []int)) *BindingRefreshScheduler {
	return &BindingRefreshScheduler{
		delay:   delay,
		refresh: refresh,
	}
}

// Schedule queues a refresh of every deployed whole-server binding
// (the same set the new port was just reserved on). It returns
// background after delay. Calling it again before the delay expires
// resets the delay and merges the binding set, so a burst of triggers
// produces a single run.
func (s *BindingRefreshScheduler) Schedule(db *gorm.DB) {
	if db == nil {
		return
	}
	ids := deployedBindingIDs(db)
	if len(ids) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		s.pending = make(map[int]struct{})
	}
	for _, id := range ids {
		s.pending[id] = struct{}{}
	}
	s.db = db
	if s.timer != nil {
		s.timer.Stop()
	}
	s.timer = time.AfterFunc(s.delay, s.fire)
}

// fire runs one debounced refresh. It runs on the timer goroutine;
// the refresh itself is serialized by runMu, so overlapping timers
// queue behind a running refresh instead of deploying twice at once.
func (s *BindingRefreshScheduler) fire() {
	s.mu.Lock()
	ids := make([]int, 0, len(s.pending))
	for id := range s.pending {
		ids = append(ids, id)
	}
	s.pending = make(map[int]struct{})
	db := s.db
	s.mu.Unlock()
	if len(ids) == 0 || db == nil {
		return
	}
	s.runMu.Lock()
	defer s.runMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), bindingRefreshTimeout)
	defer cancel()
	s.refresh(ctx, db, ids)
}

// deployedBindingIDs returns the ids of deployed whole-server
// bindings — exactly the set ReserveInboundPortOnDeployedRelays
// reserves the new port on. A local inbound runs on the panel host,
// so its port must be reserved in every deployed binding's relay
// DNAT (the relay may be this host or another server the panel
// manages; DeployBinding re-deploys over SSH either way), and the
// live DNAT rules only pick the new reserved port up on a re-deploy.
// Remote inbounds (deployed to another server) are not in this
// picture at all: their traffic must DNAT through the relay to the
// target, and the controller never schedules a refresh for them.
//
// Tunnel-mode bindings are excluded: they have no DNAT to refresh,
// and re-running their deploy would flap the tunnel (wg-quick
// down/up) for no reason. Their relays' reserved lists are still
// updated by ReserveInboundPortOnDeployedRelays (harmless, and
// correct if the binding ever switches back to whole mode).
func deployedBindingIDs(db *gorm.DB) []int {
	var bindings []XRRelayBinding
	if err := db.Where("status = ?", StatusDeployed).Find(&bindings).Error; err != nil {
		return nil
	}
	ids := make([]int, 0, len(bindings))
	for _, b := range bindings {
		if b.EffectiveMode() == BindingModeTunnel {
			continue
		}
		ids = append(ids, b.Id)
	}
	return ids
}

// refreshDeployedBindings is the production refresh function: the
// same UpdateBindingDeploy the manual "更新绑定" button runs, per
// binding. A failure is recorded on the binding row itself by
// DeployBinding (status failed + full log), so it stays visible in
// the panel; it is also logged here.
func refreshDeployedBindings(ctx context.Context, db *gorm.DB, bindingIDs []int) {
	svc := NewService(db)
	for _, id := range bindingIDs {
		if _, err := svc.UpdateBindingDeploy(ctx, id); err != nil {
			log.Printf("xrpanel: auto refresh binding %d failed: %v (see the binding log in the panel)", id, err)
		}
	}
}

// defaultBindingRefresher is the process-wide scheduler. It is
// package-level because the inbound controller builds a fresh
// xrpanel.Service per request — a per-instance scheduler would lose
// pending triggers between requests. It is built lazily (sync.Once)
// rather than in a package-level initializer: the refresh function
// calls back into Service.UpdateBindingDeploy, which can schedule a
// refresh again, so an eager initializer would be an initialization
// cycle.
var (
	defaultBindingRefresher     *BindingRefreshScheduler
	defaultBindingRefresherOnce sync.Once
)

// getBindingRefresher returns the process-wide scheduler, building it
// on first use.
func getBindingRefresher() *BindingRefreshScheduler {
	defaultBindingRefresherOnce.Do(func() {
		defaultBindingRefresher = NewBindingRefreshScheduler(bindingRefreshDelay, refreshDeployedBindings)
	})
	return defaultBindingRefresher
}

// ScheduleBindingRefreshAfterLocalInbound queues an automatic binding
// refresh after a local inbound was created. Call it after the row is
// saved; it never blocks. If no binding is deployed, it is a no-op.
func ScheduleBindingRefreshAfterLocalInbound(db *gorm.DB) {
	getBindingRefresher().Schedule(db)
}

// ScheduleWholeBindingRefresh queues a debounced refresh of every
// deployed whole-server binding (the same set the scheduler above
// refreshes). Used when something a whole-mode binding's live DNAT
// chain depends on changed after its deploy — a new tunnel binding
// on the same relay (its WireGuard port must join the chain's skip
// list) or a new single-port rule (its listen port must too). It
// never blocks; tunnel-mode bindings are never refreshed by it.
func ScheduleWholeBindingRefresh(db *gorm.DB) {
	getBindingRefresher().Schedule(db)
}
