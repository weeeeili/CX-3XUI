// Per-binding tunnel addressing (multi-egress fix, 2026-11-29).
//
// The tunnel used to be addressed by package constants: every binding
// shared interface xrpanel0 and tunnel IPs 10.99.0.1/10.99.0.2, and the
// deploy scripts overwrote /etc/wireguard/xrpanel0.conf — so deploying
// a second binding silently replaced the first binding's peer, and
// every egress dialed 10.99.0.2 (the first landing's gost) whatever
// server it belonged to.
//
// Each binding now owns one slot in the 10.99.0.0/24 pool: index i
// owns subnet 10.99.0.(4i)/30, interface xrpanel<i>, relay
// 10.99.0.(4i+1) and landing 10.99.0.(4i+2). Index 0 is exactly the
// legacy addressing (xrpanel0, 10.99.0.1/10.99.0.2), so the deployed
// greencloud tunnel keeps working without a redeploy. The pool holds
// 64 slots (indices 0-63).
//
// The index is stored on the binding (XRRelayBinding.TunnelIndex,
// nil = not assigned yet). Legacy rows are backfilled in ID order on
// first use, so the earliest binding gets 0. A deleted binding's
// index may be reused by a later binding (smallest free): deleting
// requires cancel first, and cancel removes the tunnel config and
// keys from both servers, so a reused index starts clean.
package xrpanel

import (
	"fmt"
	"sort"

	"gorm.io/gorm"
)

// MaxTunnelIndex is the largest tunnel index: 10.99.0.0/24 holds 64
// /30 subnets (indices 0-63).
const MaxTunnelIndex = 63

// TunnelParams is one binding's tunnel identity, derived purely from
// its index.
type TunnelParams struct {
	Index     int
	Subnet    string // e.g. "10.99.0.0/30"
	Interface string // e.g. "xrpanel0"
	RelayIP   string // e.g. "10.99.0.1"
	LandingIP string // e.g. "10.99.0.2"
}

// TunnelParamsForIndex derives the tunnel identity for an index.
// Index 0 returns the legacy addressing (xrpanel0, 10.99.0.1/10.99.0.2).
func TunnelParamsForIndex(index int) (TunnelParams, error) {
	if index < 0 || index > MaxTunnelIndex {
		return TunnelParams{}, fmt.Errorf("tunnel index %d out of range 0-%d (10.99.0.0/24 holds 64 /30 tunnels)", index, MaxTunnelIndex)
	}
	base := 4 * index
	return TunnelParams{
		Index:     index,
		Subnet:    fmt.Sprintf("10.99.0.%d/30", base),
		Interface: fmt.Sprintf("xrpanel%d", index),
		RelayIP:   fmt.Sprintf("10.99.0.%d", base+1),
		LandingIP: fmt.Sprintf("10.99.0.%d", base+2),
	}, nil
}

// tunnelIndexMap assigns an index to every binding in the slice:
// stored indices are kept; unassigned rows (nil TunnelIndex) take
// the smallest free index in ID order, so the earliest legacy
// binding gets 0. Pure — it never touches the DB. Callers that need
// the assignment persisted use backfillTunnelIndices.
func tunnelIndexMap(bindings []XRRelayBinding) (map[int]int, error) {
	ordered := make([]XRRelayBinding, len(bindings))
	copy(ordered, bindings)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Id < ordered[j].Id })
	used := make(map[int]bool, len(ordered))
	for _, b := range ordered {
		if b.TunnelIndex != nil {
			used[*b.TunnelIndex] = true
		}
	}
	next := func() (int, error) {
		for i := 0; i <= MaxTunnelIndex; i++ {
			if !used[i] {
				return i, nil
			}
		}
		return 0, fmt.Errorf("no free tunnel index left (10.99.0.0/24 holds %d /30 tunnels)", MaxTunnelIndex+1)
	}
	out := make(map[int]int, len(ordered))
	for _, b := range ordered {
		if b.TunnelIndex != nil {
			out[b.Id] = *b.TunnelIndex
			continue
		}
		idx, err := next()
		if err != nil {
			return nil, err
		}
		used[idx] = true
		out[b.Id] = idx
	}
	return out, nil
}

// backfillTunnelIndices persists tunnelIndexMap for every binding
// that lacks an index, and rewrites its stored TunnelSubnet to the
// derived /30 (legacy rows carry the whole /24). Rows that already
// have an index are untouched. It is idempotent: running it twice
// changes nothing the second time.
func backfillTunnelIndices(db *gorm.DB) error {
	var rows []XRRelayBinding
	if err := db.Order("id asc").Find(&rows).Error; err != nil {
		return err
	}
	indexMap, err := tunnelIndexMap(rows)
	if err != nil {
		return err
	}
	for _, b := range rows {
		if b.TunnelIndex != nil {
			continue
		}
		idx := indexMap[b.Id]
		tp, err := TunnelParamsForIndex(idx)
		if err != nil {
			return err
		}
		if err := db.Model(&XRRelayBinding{}).Where("id = ?", b.Id).Updates(map[string]any{
			"tunnel_index":  idx,
			"tunnel_subnet": tp.Subnet,
		}).Error; err != nil {
			return err
		}
	}
	return nil
}

// allocateTunnelIndex backfills legacy rows, then returns the
// smallest free index. A deleted binding's index may be reused:
// deleting requires cancel first, and cancel removes the tunnel
// config and keys from both servers, so a reused index starts clean
// — and a deploy overwrites both ends' configs anyway. Two live
// bindings can never share an index.
func allocateTunnelIndex(db *gorm.DB) (int, error) {
	if err := backfillTunnelIndices(db); err != nil {
		return 0, err
	}
	var rows []XRRelayBinding
	if err := db.Find(&rows).Error; err != nil {
		return 0, err
	}
	used := make(map[int]bool, len(rows))
	for _, b := range rows {
		if b.TunnelIndex != nil {
			used[*b.TunnelIndex] = true
		}
	}
	for i := 0; i <= MaxTunnelIndex; i++ {
		if !used[i] {
			return i, nil
		}
	}
	return 0, fmt.Errorf("no free tunnel index left (10.99.0.0/24 holds %d /30 tunnels) — delete an unused binding first", MaxTunnelIndex+1)
}

// resolveBindingTunnel returns the binding's tunnel params, backfilling
// (and persisting) a legacy nil index first, and fills the row's
// derived API fields (interface, relay/landing IP) from it.
func (s *Service) resolveBindingTunnel(b *XRRelayBinding) (TunnelParams, error) {
	if b == nil {
		return TunnelParams{}, fmt.Errorf("nil binding")
	}
	if b.TunnelIndex != nil {
		tp, err := TunnelParamsForIndex(*b.TunnelIndex)
		if err != nil {
			return TunnelParams{}, err
		}
		b.fillTunnelDerived(tp)
		return tp, nil
	}
	if err := backfillTunnelIndices(s.DB); err != nil {
		return TunnelParams{}, err
	}
	if err := s.DB.First(b, b.Id).Error; err != nil {
		return TunnelParams{}, err
	}
	if b.TunnelIndex == nil {
		return TunnelParams{}, fmt.Errorf("binding %d still has no tunnel index after backfill", b.Id)
	}
	tp, err := TunnelParamsForIndex(*b.TunnelIndex)
	if err != nil {
		return TunnelParams{}, err
	}
	b.fillTunnelDerived(tp)
	return tp, nil
}
