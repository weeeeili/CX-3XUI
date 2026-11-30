// Centralized-Xray migration: move a remote inbound (running as a
// standalone Xray unit on another server) back to the panel host's
// Xray, in place, and switch the binding to pure-tunnel mode. The
// inbound keeps its DB row, ID, port, protocol, UUID, clients and
// traffic records — only its target changes (remote row -> local +
// egress). The subscription never changes: the address was already
// the relay's.
//
// Order matters, and every step stops loudly on failure:
//  1. deploy the egress on the target server and probe it from the
//     panel host (tunnel up + forwarder answers) — see DeployEgress;
//  2. MigrateInbound: flip the row to local + egress, reload Xray.
//     The remote row is kept with status "migrated" (not deleted) and
//     the old remote unit stays running on the target as the rollback;
//  3. verify the node on the phone (exit IP = the egress server's IP,
//     speed, traffic counting, online status);
//  4. SetBindingMode(tunnel): only when NO remote inbounds remain for
//     the binding's landing — the DNAT chain is removed at the same
//     time, so the local inbounds are not stolen by PREROUTING;
//  5. CleanupMigratedInbound: remove the old remote unit + config
//     from the target and delete the tracking row (point of no
//     return — after this, rollback is a fresh remote deploy).
//
// RollbackInbound reverses step 2 while the old unit still exists:
// the remote row goes back to deployed, the egress is cleared, Xray
// is reloaded. If the old unit is already gone it re-deploys it
// (DeployRemoteInbound) instead of failing.
package xrpanel

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"

	"gorm.io/gorm"
)

// MigrationResult is the outcome of one migration step, for the UI
// log: what was checked, what changed, and how to verify it.
type MigrationResult struct {
	InboundID        int      `json:"inboundId"`
	InboundRemark    string   `json:"inboundRemark"`
	EgressServerID   int      `json:"egressServerId,omitempty"`
	EgressServerName string   `json:"egressServerName,omitempty"`
	Steps            []string `json:"steps"`
	Log              string   `json:"log"`
	Checks           []string `json:"checks,omitempty"`
}

// findDeployedBindingForLanding returns the deployed binding whose
// landing is the given server AND whose relay is this panel host —
// the tunnel the egress probe and the migration rely on. A binding
// whose relay is another server cannot carry this host's egress
// traffic.
func (s *Service) findDeployedBindingForLanding(landingID int) (*XRRelayBinding, error) {
	var bindings []XRRelayBinding
	if err := s.DB.Where("landing_id = ? AND status = ?", landingID, StatusDeployed).Order("id asc").Find(&bindings).Error; err != nil {
		return nil, err
	}
	for i := range bindings {
		relay, err := s.GetServer(bindings[i].RelayID)
		if err != nil {
			continue
		}
		if isLocalServer(relay.Address) {
			if _, err := s.resolveBindingTunnel(&bindings[i]); err != nil {
				continue
			}
			return &bindings[i], nil
		}
	}
	return nil, gorm.ErrRecordNotFound
}

// dialAddressForEgressServer resolves the tunnel address the panel
// host dials for an egress on serverID: the landing IP of the
// deployed binding from this panel host to that server. Fail-hard:
// no deployed binding means the tunnel is down and probing the
// egress would be meaningless.
func (s *Service) dialAddressForEgressServer(serverID int) (string, error) {
	b, err := s.findDeployedBindingForLanding(serverID)
	if err != nil {
		return "", err
	}
	tp, err := s.resolveBindingTunnel(b)
	if err != nil {
		return "", err
	}
	return tp.LandingIP, nil
}

// remainingRemoteInboundsForLanding lists the deployed remote inbounds
// still targeting the given landing server. The tunnel-mode switch
// refuses while this list is non-empty: those inbounds still need
// the DNAT chain to reach the landing.
func (s *Service) remainingRemoteInboundsForLanding(landingID int) ([]XRRemoteInbound, error) {
	var rows []XRRemoteInbound
	if err := s.DB.Where("server_id = ? AND status = ?", landingID, StatusDeployed).Order("inbound_id asc").Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

// MigrateInbound moves one remote inbound back to the panel host's
// Xray, in place: the same DB row (ID, port, protocol, UUID, clients,
// traffic records all kept), the remote row kept with status
// "migrated" as the rollback record, the inbound's egress set to the
// given server, and the panel host's Xray reloaded so the new egress
// rule takes effect. The old remote unit is NOT stopped — it stays
// running on the target as the rollback until CleanupMigratedInbound.
//
// Preconditions (checked before anything changes): the inbound has a
// remote row, the egress exists and is deployed, a deployed binding
// connects this panel host to the egress server, and the egress
// answers a probe from the panel host. If the Xray reload fails after
// the flip, the flip is rolled back in the DB and the error is
// returned with the rollback noted — the panel never stays in a
// half-migrated state.
func (s *Service) MigrateInbound(ctx context.Context, inboundID, egressServerID int) (*MigrationResult, error) {
	var ib model.Inbound
	if err := s.DB.First(&ib, inboundID).Error; err != nil {
		return nil, fmt.Errorf("inbound %d not found: %w", inboundID, err)
	}
	remote, err := s.GetRemoteInbound(inboundID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("inbound %d (%q) is not a remote inbound — it already runs on the panel host", inboundID, ib.Remark)
		}
		return nil, err
	}
	if remote.Status == StatusMigrated {
		return nil, fmt.Errorf("inbound %d (%q) was already migrated to local (egress server %d) — it is not remote any more", inboundID, ib.Remark, remote.ServerId)
	}
	egressServer, err := s.GetServer(egressServerID)
	if err != nil {
		return nil, fmt.Errorf("egress server %d not found: %w", egressServerID, err)
	}
	var eg XREgress
	if err := s.DB.Where("server_id = ?", egressServerID).First(&eg).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("server %q has no egress — deploy an egress on it first (servers page), then migrate", egressServer.Name)
		}
		return nil, err
	}
	if eg.Status != StatusDeployed {
		return nil, fmt.Errorf("egress on %q is %s, not deployed — deploy it first, then migrate", egressServer.Name, eg.Status)
	}
	binding, err := s.findDeployedBindingForLanding(egressServerID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("no deployed binding from this panel host to %q — deploy the whole-server binding first, then migrate", egressServer.Name)
		}
		return nil, err
	}
	// Step 1 (verify before moving): the egress must answer from the
	// panel host through the tunnel. A probe failure stops the
	// migration before any DB row changes.
	probe, err := s.testEgressLocal(ctx, &eg)
	if err != nil {
		return nil, fmt.Errorf("egress probe on %q failed — the tunnel or the forwarder is down, migrate nothing: %w", egressServer.Name, err)
	}

	res := &MigrationResult{
		InboundID:        inboundID,
		InboundRemark:    ib.Remark,
		EgressServerID:   egressServerID,
		EgressServerName: egressServer.Name,
		Steps: []string{
			fmt.Sprintf("egress on %q probed from the panel host: %s", egressServer.Name, probe.Message),
			fmt.Sprintf("binding %d (relay %d -> landing %d) is deployed, tunnel is up", binding.Id, binding.RelayID, binding.LandingID),
			fmt.Sprintf("remote row %d (target %q, was %s) kept as rollback record", remote.Id, egressServer.Name, remote.Status),
		},
		Checks: []string{
			fmt.Sprintf("phone: open the node %q — it must connect and its exit IP must be %q's IP (%s)", ib.Remark, egressServer.Name, egressServer.Address),
			"panel: the client's traffic must count on this inbound (traffic page), and the client must show online while connected",
			"panel: the client's recorded IPs must show the real client IP, not 10.99.0.1",
		},
	}

	// Step 2 (flip): remote row -> migrated, inbound -> local + egress.
	previousEgress := ib.XREgressServerID
	previousRemoteStatus := remote.Status
	remote.Status = StatusMigrated
	remote.Log = truncateLog(remote.Log + "\n=== migrated to local, egress server " + fmt.Sprint(egressServerID) + " ===\n")
	if err := s.DB.Save(remote).Error; err != nil {
		return nil, fmt.Errorf("cannot mark the remote row migrated: %w", err)
	}
	ib.XREgressServerID = egressServerID
	if err := s.DB.Save(&ib).Error; err != nil {
		remote.Status = previousRemoteStatus
		_ = s.DB.Save(remote).Error
		return nil, fmt.Errorf("cannot set the inbound egress: %w", err)
	}
	// Step 3 (apply): reload the panel host's Xray so the new egress
	// rule takes effect. On failure, roll the DB flip back and report
	// both errors — the panel must never stay half-migrated.
	if s.XrayReloader == nil {
		ib.XREgressServerID = previousEgress
		_ = s.DB.Save(&ib).Error
		remote.Status = previousRemoteStatus
		_ = s.DB.Save(remote).Error
		return nil, fmt.Errorf("Xray reload is not wired (RegisterRoutes was not given a reloader) — migration of inbound %d was rolled back", inboundID)
	}
	if err := s.XrayReloader(); err != nil {
		ib.XREgressServerID = previousEgress
		_ = s.DB.Save(&ib).Error
		remote.Status = previousRemoteStatus
		_ = s.DB.Save(remote).Error
		return nil, fmt.Errorf("Xray reload failed after the flip — the migration was rolled back: %w", err)
	}
	res.Steps = append(res.Steps,
		fmt.Sprintf("inbound %d (%q) is now local with egress %q; Xray reloaded", inboundID, ib.Remark, egressServer.Name),
		"old remote unit xrpanel-inbound-"+fmt.Sprint(inboundID)+" is still running on "+egressServer.Name+" as the rollback — do NOT clean stale units until the node is verified",
	)
	res.Log = strings.Join(res.Steps, "\n")
	return res, nil
}

// RollbackInbound reverses a migration while the old remote unit
// still exists: the remote row goes back to deployed, the inbound's
// egress is cleared, and Xray is reloaded. If the old unit is already
// gone (stopped or cleaned), it is re-deployed from the current DB
// state instead of failing — the clients and config are still in the
// panel DB. A migrated inbound whose remote row is already deleted
// cannot be rolled back (cleanup already ran); that is a fresh remote
// deploy, not a rollback.
func (s *Service) RollbackInbound(ctx context.Context, inboundID int) (*MigrationResult, error) {
	var ib model.Inbound
	if err := s.DB.First(&ib, inboundID).Error; err != nil {
		return nil, fmt.Errorf("inbound %d not found: %w", inboundID, err)
	}
	remote, err := s.GetRemoteInbound(inboundID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("inbound %d (%q) has no remote row — nothing to roll back to (the migration cleanup already ran; deploy it remotely again from the inbound list)", inboundID, ib.Remark)
		}
		return nil, err
	}
	if remote.Status != StatusMigrated {
		return nil, fmt.Errorf("inbound %d (%q) is not migrated (remote row is %s) — nothing to roll back", inboundID, ib.Remark, remote.Status)
	}
	target, err := s.GetServer(remote.ServerId)
	if err != nil {
		return nil, fmt.Errorf("rollback target server %d not found: %w", remote.ServerId, err)
	}
	res := &MigrationResult{
		InboundID:        inboundID,
		InboundRemark:    ib.Remark,
		EgressServerID:   remote.ServerId,
		EgressServerName: target.Name,
	}

	// Is the old unit still running on the target? A missing unit is
	// re-deployed; a running unit just needs the row flipped back.
	unit := "xrpanel-inbound-" + fmt.Sprint(inboundID) + ".service"
	out, probeErr := s.Deployer.SSH.Run(ctx, target, "systemctl is-active --quiet "+unit+" && echo UNIT_ACTIVE || echo UNIT_MISSING\n")
	unitActive := probeErr == nil && strings.Contains(out, "UNIT_ACTIVE")
	if !unitActive {
		res.Steps = append(res.Steps, "old remote unit "+unit+" is no longer running on "+target.Name+" — re-deploying it from the panel DB")
		// Flip the row back to deployed BEFORE the re-deploy: the
		// deploy endpoint refuses "migrated" rows (they must be
		// rolled back first), and this IS the rollback. On a deploy
		// failure DeployRemoteInbound overwrites the row with failed.
		remote.Status = StatusDeployed
		remote.Log = truncateLog(remote.Log + "\n=== rollback re-deploy started ===\n")
		if err := s.DB.Save(remote).Error; err != nil {
			return nil, fmt.Errorf("cannot restore the remote row: %w", err)
		}
		if _, err := s.DeployRemoteInbound(ctx, inboundID, remote.ServerId); err != nil {
			return nil, fmt.Errorf("rollback re-deploy of inbound %d to %q failed: %w", inboundID, target.Name, err)
		}
		res.Steps = append(res.Steps, "remote unit re-deployed on "+target.Name)
	} else {
		remote.Status = StatusDeployed
		remote.Log = truncateLog(remote.Log + "\n=== rolled back from migration ===\n")
		if err := s.DB.Save(remote).Error; err != nil {
			return nil, fmt.Errorf("cannot restore the remote row: %w", err)
		}
		res.Steps = append(res.Steps, "old remote unit "+unit+" is still running on "+target.Name+" — remote row restored to deployed")
	}

	// The inbound goes back to remote: clear the egress and reload
	// Xray so the egress rule drops out of the local config.
	ib.XREgressServerID = 0
	if err := s.DB.Save(&ib).Error; err != nil {
		return nil, fmt.Errorf("cannot clear the inbound egress: %w", err)
	}
	if s.XrayReloader == nil {
		return nil, fmt.Errorf("Xray reload is not wired — the egress was cleared in the DB but the local Xray config was not reloaded")
	}
	if err := s.XrayReloader(); err != nil {
		return nil, fmt.Errorf("Xray reload failed after rollback: %w", err)
	}
	res.Steps = append(res.Steps, "inbound "+fmt.Sprint(inboundID)+" ("+ib.Remark+") is remote again on "+target.Name+"; Xray reloaded")
	res.Log = strings.Join(res.Steps, "\n")
	return res, nil
}

// CleanupMigratedInbound removes the old remote unit + config from
// the target server and deletes the tracking row. This is the point
// of no return: after it, rollback is impossible and the node can
// only be made remote again by a fresh deploy. Run it only after
// the migrated node is verified (exit IP, speed, traffic, online
// status) AND the binding is in tunnel mode.
func (s *Service) CleanupMigratedInbound(ctx context.Context, serverID, inboundID int) (*MigrationResult, error) {
	var ib model.Inbound
	if err := s.DB.First(&ib, inboundID).Error; err != nil {
		return nil, fmt.Errorf("inbound %d not found: %w", inboundID, err)
	}
	remote, err := s.GetRemoteInbound(inboundID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("inbound %d (%q) has no remote row — nothing to clean up", inboundID, ib.Remark)
		}
		return nil, err
	}
	if remote.Status != StatusMigrated {
		return nil, fmt.Errorf("inbound %d (%q) is not migrated (remote row is %s) — cleanup only applies to a migrated inbound", inboundID, ib.Remark, remote.Status)
	}
	if remote.ServerId != serverID {
		return nil, fmt.Errorf("inbound %d was migrated from server %d, not %d", inboundID, remote.ServerId, serverID)
	}
	target, err := s.GetServer(serverID)
	if err != nil {
		return nil, fmt.Errorf("target server %d not found: %w", serverID, err)
	}
	if err := s.CancelRemoteInbound(ctx, inboundID); err != nil {
		return nil, fmt.Errorf("cleanup of the old remote unit on %q failed — the tracking row was kept: %w", target.Name, err)
	}
	res := &MigrationResult{
		InboundID:        inboundID,
		InboundRemark:    ib.Remark,
		EgressServerID:   serverID,
		EgressServerName: target.Name,
		Steps: []string{
			"old remote unit xrpanel-inbound-" + fmt.Sprint(inboundID) + " and its config were removed from " + target.Name,
			"tracking row deleted — the migration of this inbound is complete and cannot be rolled back",
		},
		Log: "cleanup complete for inbound " + fmt.Sprint(inboundID) + " on " + target.Name,
	}
	return res, nil
}

// SetBindingMode switches a binding between whole-server relay and
// pure tunnel. Switching to tunnel is guarded: no deployed remote
// inbounds may remain for the binding's landing, because those
// inbounds still need the DNAT chain to reach the landing — the
// switch would break them. The mode is saved first, then the binding
// is redeployed (if it is deployed) so the tunnel-mode scripts run
// and their markers are verified; a failed redeploy leaves the
// binding failed with the full log, and the mode field already
// records the intended mode so the operator can see what was
// attempted. A pending binding just records the mode — the next
// deploy uses it.
func (s *Service) SetBindingMode(ctx context.Context, id int, mode string) (*XRRelayBinding, error) {
	row, err := s.GetBinding(id)
	if err != nil {
		return nil, err
	}
	want := BindingModeWhole
	if mode == BindingModeTunnel {
		want = BindingModeTunnel
	} else if mode != "" && mode != BindingModeWhole {
		return nil, fmt.Errorf("unknown binding mode %q (want %q or %q)", mode, BindingModeWhole, BindingModeTunnel)
	}
	if want == BindingModeTunnel {
		remaining, err := s.remainingRemoteInboundsForLanding(row.LandingID)
		if err != nil {
			return nil, err
		}
		if len(remaining) > 0 {
			var ids []string
			for _, r := range remaining {
				ids = append(ids, fmt.Sprintf("%d", r.InboundId))
			}
			return nil, fmt.Errorf("cannot switch binding %d to tunnel mode: %d remote inbound(s) still run on the landing (inbound %s) — migrate them to local first, then switch", id, len(remaining), strings.Join(ids, ", "))
		}
	}
	if want == BindingModeWhole {
		// Refuse early: deploying it later would fail the same way
		// (at most one deployed whole-mode binding — shared DNAT
		// chain), and refusing here leaves the mode untouched.
		probe := *row
		probe.Mode = BindingModeWhole
		if err := s.checkBindingDeployConflicts(&probe); err != nil {
			return nil, err
		}
	}
	if row.Mode == want {
		return row, nil
	}
	prevMode := row.EffectiveMode()
	row.Mode = want
	if err := s.DB.Save(row).Error; err != nil {
		return nil, err
	}
	if row.Status != StatusDeployed {
		return row, nil
	}
	if want == BindingModeTunnel && prevMode == BindingModeWhole {
		// Whole->tunnel: this binding owned the XR-RELAY chain, so
		// the redeploy must remove it (removeChain=true). A plain
		// tunnel deploy would leave the chain alone.
		return s.deployBinding(ctx, id, true)
	}
	// Deployed: redeploy with the new mode so the scripts run and
	// the tunnel-mode markers are verified. UpdateBindingDeploy
	// re-marks the binding deployed with a fresh timestamp, or failed
	// with the full log on error.
	return s.UpdateBindingDeploy(ctx, id)
}

// testEgressLocal probes one egress from the panel host (through the
// tunnel) using the shared SOCKS5 probe. It runs locally, not over
// SSH: the prober is this panel host, which dials the egress server's
// own tunnel landing address (from its binding). The egress row must
// be deployed; the probe result carries latency and whether the
// handshake was verified.
func (s *Service) testEgressLocal(ctx context.Context, eg *XREgress) (*Socks5TestResult, error) {
	password, err := DecryptSecret(eg.PasswordEncrypted)
	if err != nil {
		return nil, err
	}
	dialIP, err := s.dialAddressForEgressServer(eg.ServerId)
	if err != nil {
		return nil, err
	}
	script := "set -e\n" + egressProbeScript(eg, password, dialIP)
	out, err := s.runLocalScript(ctx, script)
	if err != nil {
		return nil, fmt.Errorf("%s", socks5TestError(out, err))
	}
	res := &Socks5TestResult{Reachable: true, Handshake: strings.Contains(out, "SOCKS5_HANDSHAKE_OK")}
	if m := socks5LatencyRe.FindStringSubmatch(out); m != nil {
		var ms int64
		fmt.Sscanf(m[1], "%d", &ms)
		res.LatencyMs = ms
	}
	if res.Handshake {
		res.Message = fmt.Sprintf("egress SOCKS5 reachable, handshake verified, latency %d ms", res.LatencyMs)
	} else {
		res.Message = fmt.Sprintf("egress SOCKS5 reachable (TCP), latency %d ms — handshake not verified (no python3 on the panel host)", res.LatencyMs)
	}
	return res, nil
}
