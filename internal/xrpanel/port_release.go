// Port release on inbound deletion.
//
// Creation reserves an inbound's port (ReserveInboundPortOnDeployedRelays
// for local inbounds, DeployRemoteInbound for remote ones) but nothing
// ever released it: deleting an inbound left its port in the server's
// reserved list forever, so the DNAT skip list — and the Servers page —
// accumulated dead ports. The functions here mirror the add paths:
// release the port from every server it was reserved on, but only when
// nothing else still needs it there.

package xrpanel

import (
	"errors"
	"fmt"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"

	"gorm.io/gorm"
)

// ReleaseInboundPort removes one port from a server's reserved ports.
// It is the mirror of ReserveInboundPort: system ports (panel,
// subscription, SSH, WireGuard) are never removed, and removing a port
// that is not listed is a no-op. It returns whether the stored list
// changed.
func (s *Service) ReleaseInboundPort(serverID, port int) (bool, error) {
	if port < 1 || port > 65535 {
		return false, fmt.Errorf("port %d is out of range 1-65535", port)
	}
	server, err := s.GetServer(serverID)
	if err != nil {
		return false, err
	}
	if IsSystemReservedPort(server, port, DefaultWireGuardPort) {
		return false, nil
	}
	next := RemoveReservedPort(server.ReservedPorts, port)
	if next == server.ReservedPorts {
		return false, nil
	}
	if err := s.DB.Model(&XRServer{}).Where("id = ?", serverID).Update("reserved_ports", next).Error; err != nil {
		return false, err
	}
	return true, nil
}

// portStillNeededOnServer reports whether port must stay reserved on
// serverID for something other than excludeInboundID: another inbound
// that uses the port on this server, a single-port rule listening on
// it, or a SOCKS5 entry on it.
//
// Which inbounds count depends on where they run: a local inbound's
// port was reserved on every deployed binding's relay, so any other
// local inbound with the same port needs it on every relay; a remote
// inbound's port was reserved only on its target, so it counts only
// when its target is this server.
func (s *Service) portStillNeededOnServer(serverID, port, excludeInboundID int) (bool, error) {
	var ruleCount int64
	if err := s.DB.Model(&XRRelayRule{}).Where("relay_id = ? AND listen_port = ?", serverID, port).Count(&ruleCount).Error; err != nil {
		return false, err
	}
	if ruleCount > 0 {
		return true, nil
	}
	var socksCount int64
	if err := s.DB.Model(&XRSocks5Relay{}).Where("relay_id = ? AND socks_port = ?", serverID, port).Count(&socksCount).Error; err != nil {
		return false, err
	}
	if socksCount > 0 {
		return true, nil
	}
	var others []model.Inbound
	if err := s.DB.Where("port = ? AND id != ?", port, excludeInboundID).Find(&others).Error; err != nil {
		return false, err
	}
	for _, ib := range others {
		row, err := s.GetRemoteInbound(ib.Id)
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return true, nil
			}
			return false, err
		}
		if row.ServerId == serverID {
			return true, nil
		}
	}
	return false, nil
}

// ReleaseInboundPortIfUnused removes port from serverID's reserved
// ports unless something else still needs it there (another inbound, a
// single-port rule, a SOCKS5 entry, or a system port). It returns
// whether the stored list changed.
func (s *Service) ReleaseInboundPortIfUnused(serverID, port, excludeInboundID int) (bool, error) {
	needed, err := s.portStillNeededOnServer(serverID, port, excludeInboundID)
	if err != nil {
		return false, err
	}
	if needed {
		return false, nil
	}
	return s.ReleaseInboundPort(serverID, port)
}

// ReleaseDeletedInboundPort releases one deleted inbound's port from
// every server it was reserved on, mirroring how it was added:
//   - a remote inbound's port was reserved on its deploy target
//     (remoteTargetID, captured before CancelRemoteInbound drops the
//     tracking row);
//   - a local inbound's port was reserved on the relays of the
//     whole-server bindings, so it is released on the relays of every
//     binding (any status — a cancelled binding's relay still carries
//     the stale entry in its list).
//
// It returns the ids of the servers whose stored list actually
// changed. A port another inbound, rule or SOCKS5 entry still needs
// stays put; system ports are never removed.
func (s *Service) ReleaseDeletedInboundPort(inboundID, port, remoteTargetID int) ([]int, error) {
	servers := map[int]bool{}
	if remoteTargetID > 0 {
		servers[remoteTargetID] = true
	} else {
		var bindings []XRRelayBinding
		if err := s.DB.Find(&bindings).Error; err != nil {
			return nil, err
		}
		for _, b := range bindings {
			servers[b.RelayID] = true
		}
	}
	changed := []int{}
	for serverID := range servers {
		ok, err := s.ReleaseInboundPortIfUnused(serverID, port, inboundID)
		if err != nil {
			return changed, err
		}
		if ok {
			changed = append(changed, serverID)
		}
	}
	return changed, nil
}
