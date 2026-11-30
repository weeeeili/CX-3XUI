// Centralized-Xray egress (出口）: instead of running a separate Xray on
// each remote server, every inbound runs on the panel host's Xray, and
// an inbound's traffic can exit through a remote server — the egress.
// An egress is one gost SOCKS5 listener on an XRPanel server, bound to
// its own tunnel address (the landing IP of its binding: 10.99.0.2 for
// index 0, 10.99.0.6 for index 1, … — see tunnel.go), deployed
// by the panel over SSH with a systemd unit and autostart. The panel
// host's Xray dials it for every inbound whose XREgressServerID points
// at that server (see InjectInboundEgress): one socks outbound per
// egress server (tag xr-egress-<serverId>) plus one routing rule per
// inbound (inboundTag -> that outbound).
//
// The outbound + rule are DERIVED from the xr_egresses rows and the
// inbounds' XREgressServerID at config-build time (GetXrayConfig calls
// InjectInboundEgress), not stored in the Xray template: deploying an
// egress and picking it on an inbound reloads Xray, cancelling it
// refuses while inbounds still reference it (so traffic can never
// silently fall back to a direct exit). Injection is idempotent by
// tag prefix (xr-egress-): any existing outbound/rule carrying one is
// dropped before the fresh ones are added. Per-client SOCKS5 rules
// (xr-socks5-*) always precede egress rules in the routing table, so
// a per-client egress wins over the per-inbound one.
//
// The landing runs no Xray in this layout: the binding must be in
// tunnel mode (no DNAT/MASQUERADE, no landing policy routing), and
// the migration moves the remote inbounds back to the panel host
// before the mode switch (see migration.go).
package xrpanel

import (
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/gorm"
)

// DefaultEgressSocksPort is the SOCKS5 listen port for a new egress.
const DefaultEgressSocksPort = 1080

// DefaultEgressUsername is the SOCKS5 username for a panel-generated
// egress credential (the password is random per egress).
const DefaultEgressUsername = "egress"

// EgressOutboundTag is the Xray outbound tag for an egress server.
// One outbound per server, shared by every inbound that uses it.
// Namespaced so it never collides with an admin's own outbound tags.
func EgressOutboundTag(serverID int) string {
	return fmt.Sprintf("xr-egress-%d", serverID)
}

// egressUnitName is the systemd unit for one egress row.
func egressUnitName(id int) string {
	return fmt.Sprintf("xrpanel-egress-%d", id)
}

// egressDialAddresses resolves, for each server id, the tunnel
// address the panel host dials for an egress on that server: the
// landing IP of the deployed binding from this panel host to that
// server (see tunnel.go — index 0 is 10.99.0.2, index 1 is
// 10.99.0.6, …). Only bindings whose relay IS this panel host count:
// a binding on another relay cannot carry this host's egress traffic.
//
// Fail-soft by design (it is used by the config injector): a server
// with no deployed binding falls back to the legacy index-0 address
// 10.99.0.2 with a warning, so a deployed egress keeps its old
// behaviour in the single-binding layout even if its binding row was
// deleted out-of-band. Callers that deploy or probe (fail-hard) must
// resolve the binding through the service instead — DeployEgress
// refuses to deploy without one.
func dialAddressesForServers(db *gorm.DB, serverIDs []int) map[int]string {
	out := make(map[int]string, len(serverIDs))
	for _, id := range serverIDs {
		out[id] = TunnelLandingIP
	}
	var bindings []XRRelayBinding
	if err := db.Where("status = ?", StatusDeployed).Order("id asc").Find(&bindings).Error; err != nil {
		log.Printf("xrpanel: egress dial addresses: list deployed bindings failed: %v", err)
		return out
	}
	if len(bindings) == 0 {
		return out
	}
	var servers []XRServer
	if err := db.Find(&servers).Error; err != nil {
		log.Printf("xrpanel: egress dial addresses: list servers failed: %v", err)
		return out
	}
	byID := make(map[int]*XRServer, len(servers))
	for i := range servers {
		byID[servers[i].Id] = &servers[i]
	}
	indexMap, err := tunnelIndexMap(bindings)
	if err != nil {
		log.Printf("xrpanel: egress dial addresses: tunnel index assignment failed: %v", err)
		return out
	}
	resolved := make(map[int]bool, len(serverIDs))
	for _, b := range bindings {
		relay := byID[b.RelayID]
		if relay == nil || !isLocalServer(relay.Address) {
			continue
		}
		tp, err := TunnelParamsForIndex(indexMap[b.Id])
		if err != nil {
			continue
		}
		if resolved[b.LandingID] {
			continue // first deployed binding (lowest id) wins per landing
		}
		out[b.LandingID] = tp.LandingIP
		resolved[b.LandingID] = true
	}
	for _, id := range serverIDs {
		if !resolved[id] {
			log.Printf("xrpanel: egress dial address for server %d: no deployed binding from this panel host — falling back to %s", id, TunnelLandingIP)
		}
	}
	return out
}

// InjectInboundEgress appends one socks outbound per deployed egress
// server that at least one enabled local inbound uses, and one routing
// rule per such inbound {type: field, inboundTag: [tag],
// outboundTag: xr-egress-<serverId>}. The rules are inserted right
// after the last per-client SOCKS5 rule (xr-socks5-*) and before the
// template's own rules, so a per-client egress always wins over the
// per-inbound one, and both win over the catch-all. It is called from
// GetXrayConfig, after InjectSocks5Egress.
//
// Fail-soft by design, like the other injectors in xray.go: a missing
// table, an unparsable section or a single unresolvable row only logs
// a warning and skips that row — it must never break building the
// panel's Xray config. (DeployEgress resolves the same row fail-hard
// before marking it deployed, so a deployed egress is expected to
// inject.)
func InjectInboundEgress(cfg *xray.Config, db *gorm.DB) {
	if cfg == nil || db == nil {
		return
	}
	if !db.Migrator().HasTable(&XREgress{}) {
		return
	}
	var egresses []XREgress
	if err := db.Where("status = ?", StatusDeployed).Order("id asc").Find(&egresses).Error; err != nil {
		log.Printf("xrpanel: inbound egress injection: list deployed egresses failed: %v", err)
		return
	}
	if len(egresses) == 0 {
		return
	}
	byServer := make(map[int]*XREgress, len(egresses))
	for i := range egresses {
		byServer[egresses[i].ServerId] = &egresses[i]
	}
	var inbounds []model.Inbound
	if err := db.Where("xr_egress_server_id > 0 AND enable = ?", true).Order("id asc").Find(&inbounds).Error; err != nil {
		log.Printf("xrpanel: inbound egress injection: list inbounds with an egress failed: %v", err)
		return
	}
	if len(inbounds) == 0 {
		return
	}

	var outbounds []any
	if len(cfg.OutboundConfigs) > 0 {
		if err := json.Unmarshal(cfg.OutboundConfigs, &outbounds); err != nil {
			log.Printf("xrpanel: inbound egress injection: outbounds section is unparsable, skipping injection: %v", err)
			return
		}
	}
	routing := map[string]any{}
	if len(cfg.RouterConfig) > 0 {
		if err := json.Unmarshal(cfg.RouterConfig, &routing); err != nil {
			log.Printf("xrpanel: inbound egress injection: routing section is unparsable, skipping injection: %v", err)
			return
		}
	}
	rules, _ := routing["rules"].([]any)

	// Idempotency by tag prefix: drop any previous outbound/rule
	// carrying an xr-egress-* tag before adding the fresh ones, so
	// rebuilding the config twice (or cancelling an egress and
	// re-adding it) never duplicates anything.
	outbounds = dropOutboundWithTagPrefix(outbounds, "xr-egress-")
	rules = dropRuleWithOutboundTagPrefix(rules, "xr-egress-")

	used := make(map[int]bool)
	var newOutbounds []any
	var newRules []any
	// One dial address per egress server, from that server's own
	// binding (index 0 dials 10.99.0.2, index 1 dials 10.99.0.6, …).
	// Egresses on different servers must never share one address:
	// the old code dialed the constant 10.99.0.2 for every egress, so
	// a second egress's outbound reached the first landing's gost
	// with the wrong password.
	dialByServer := dialAddressesForServers(db, egressServerIDs(egresses))
	for _, ib := range inbounds {
		eg := byServer[ib.XREgressServerID]
		if eg == nil {
			log.Printf("xrpanel: inbound egress injection: inbound %d (%q) points at server %d with no deployed egress, skipping (traffic exits directly)", ib.Id, ib.Remark, ib.XREgressServerID)
			continue
		}
		tag := strings.TrimSpace(ib.Tag)
		if tag == "" {
			log.Printf("xrpanel: inbound egress injection: inbound %d has no tag, skipping", ib.Id)
			continue
		}
		if ib.Protocol == model.MTProto || ib.Protocol == model.AmneziaWG || ib.Protocol == model.TUIC {
			log.Printf("xrpanel: inbound egress injection: inbound %d (%q) is %s, which does not run in the local Xray config, skipping", ib.Id, ib.Remark, ib.Protocol)
			continue
		}
		if !used[eg.ServerId] {
			used[eg.ServerId] = true
			password, err := DecryptSecret(eg.PasswordEncrypted)
			if err != nil {
				log.Printf("xrpanel: inbound egress injection: egress %d (server %d) password undecryptable, skipping: %v", eg.Id, eg.ServerId, err)
				continue
			}
			newOutbounds = append(newOutbounds, map[string]any{
				"tag":      EgressOutboundTag(eg.ServerId),
				"protocol": "socks",
				"settings": map[string]any{
					"servers": []any{map[string]any{
						"address": dialByServer[eg.ServerId],
						"port":    eg.SocksPort,
						"users": []any{map[string]any{
							"user": eg.Username,
							"pass": password,
						}},
					}},
				},
			})
		}
		newRules = append(newRules, map[string]any{
			"type":        "field",
			"inboundTag":  []any{tag},
			"outboundTag": EgressOutboundTag(eg.ServerId),
		})
	}
	if len(newOutbounds) == 0 {
		return
	}

	merged := make([]any, 0, len(outbounds)+len(newOutbounds))
	merged = append(merged, outbounds...)
	merged = append(merged, newOutbounds...)
	combined, err := json.Marshal(merged)
	if err != nil {
		log.Printf("xrpanel: inbound egress injection: failed to rebuild outbounds section, skipping injection: %v", err)
		return
	}
	cfg.OutboundConfigs = json_util.RawMessage(combined)

	routing["rules"] = insertEgressRules(rules, newRules)
	newRouting, err := json.Marshal(routing)
	if err != nil {
		log.Printf("xrpanel: inbound egress injection: failed to rebuild routing section, skipping injection: %v", err)
		return
	}
	cfg.RouterConfig = json_util.RawMessage(newRouting)
}

// insertEgressRules inserts the new egress rules right after the last
// per-client SOCKS5 rule (xr-socks5-*) and before the template's own
// rules, so a per-client egress always wins over the per-inbound one.
func insertEgressRules(rules []any, newRules []any) []any {
	idx := 0
	for i, r := range rules {
		if m, ok := r.(map[string]any); ok {
			if t, _ := m["outboundTag"].(string); strings.HasPrefix(t, "xr-socks5-") {
				idx = i + 1
			}
		}
	}
	out := make([]any, 0, len(rules)+len(newRules))
	out = append(out, rules[:idx]...)
	out = append(out, newRules...)
	out = append(out, rules[idx:]...)
	return out
}

func dropOutboundWithTagPrefix(outbounds []any, prefix string) []any {
	kept := outbounds[:0]
	for _, o := range outbounds {
		if m, ok := o.(map[string]any); ok {
			if t, _ := m["tag"].(string); strings.HasPrefix(t, prefix) {
				continue
			}
		}
		kept = append(kept, o)
	}
	return kept
}

func dropRuleWithOutboundTagPrefix(rules []any, prefix string) []any {
	kept := rules[:0]
	for _, r := range rules {
		if m, ok := r.(map[string]any); ok {
			if t, _ := m["outboundTag"].(string); strings.HasPrefix(t, prefix) {
				continue
			}
		}
		kept = append(kept, r)
	}
	return kept
}

// egressServerIDs returns the distinct server ids of the egress rows.
func egressServerIDs(egresses []XREgress) []int {
	seen := make(map[int]bool, len(egresses))
	out := make([]int, 0, len(egresses))
	for _, eg := range egresses {
		if !seen[eg.ServerId] {
			seen[eg.ServerId] = true
			out = append(out, eg.ServerId)
		}
	}
	return out
}

// egressDeployScript renders the deploy script for one egress: install
// gost if missing, write the systemd unit (listener bound to the
// tunnel address only, never 0.0.0.0 — the forwarder is only reachable
// through the WireGuard tunnel), enable + restart it, and verify it
// is active. dialIP is this egress server's own tunnel landing
// address (from its binding). The unit file is written first and the
// service is restarted (not just enabled), so re-deploying over a
// running unit picks up the new credentials. On success it prints EGRESS_ACTIVE.
//
// Boot ordering: the unit starts After (and Wants) this binding's
// wg-quick@ unit, so after a reboot the tunnel is up before gost
// tries to bind the tunnel address. Restart=always is the second
// line of defence: even if the tunnel is late (the relay reboots at
// the same time and the handshake takes a while), the unit retries
// every 5s until the bind succeeds.
func egressDeployScript(eg *XREgress, password, dialIP string, tp TunnelParams) string {
	unit := egressUnitName(eg.Id)
	var sb strings.Builder
	sb.WriteString("set -e\n")
	sb.WriteString(installToolSnippet)
	sb.WriteString("install_gost\n")
	sb.WriteString("cat > /etc/systemd/system/" + unit + ".service <<'EOF'\n")
	sb.WriteString("[Unit]\n")
	fmt.Fprintf(&sb, "Description=XRPanel egress SOCKS5 forwarder (server %d)\n", eg.ServerId)
	fmt.Fprintf(&sb, "After=network-online.target wg-quick@%s.service\n", tp.Interface)
	fmt.Fprintf(&sb, "Wants=network-online.target wg-quick@%s.service\n\n", tp.Interface)
	sb.WriteString("[Service]\nType=simple\n")
	// Credentials are URL-escaped: the panel-generated password is
	// alphanumeric, but a hand-edited one may contain URL-special
	// characters, and gost parses the -L argument as a URL.
	fmt.Fprintf(&sb, "ExecStart=/usr/local/bin/gost -L socks5://%s:%s@%s:%d\n",
		url.QueryEscape(eg.Username), url.QueryEscape(password), dialIP, eg.SocksPort)
	sb.WriteString("Restart=always\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\nEOF\n")
	sb.WriteString("systemctl daemon-reload\n")
	sb.WriteString("systemctl enable " + unit + "\n")
	sb.WriteString("systemctl restart " + unit + "\n")
	sb.WriteString("sleep 1\n")
	sb.WriteString("systemctl is-active --quiet " + unit + " || { echo \"ERROR: egress unit " + unit + " is not active after deploy\"; exit 1; }\n")
	sb.WriteString("echo EGRESS_ACTIVE\n")
	return sb.String()
}

// egressCancelScript renders the cancel script for one egress: stop +
// disable the unit, remove it, reload systemd. Idempotent — running it
// twice is fine. On success it prints EGRESS_REMOVED.
func egressCancelScript(eg *XREgress) string {
	unit := egressUnitName(eg.Id)
	var sb strings.Builder
	sb.WriteString("set -e\n")
	sb.WriteString("systemctl disable --now " + unit + " 2>/dev/null || true\n")
	sb.WriteString("rm -f /etc/systemd/system/" + unit + ".service\n")
	sb.WriteString("systemctl daemon-reload\n")
	sb.WriteString("echo EGRESS_REMOVED\n")
	return sb.String()
}

// egressProbeScript renders the probe for one egress: the shared
// SOCKS5 probe (socksProbeScript) against the egress server's own
// tunnel address, run from the panel host — the probe proves the
// tunnel is up AND the forwarder answers a SOCKS5 handshake. The
// error wording says the egress on the landing machine, not the
// landing's public IP, because the listener is only reachable
// through the tunnel.
func egressProbeScript(eg *XREgress, password, dialIP string) string {
	return socksProbeScript(
		dialIP, eg.SocksPort, eg.Username, password,
		"egress SOCKS5", "from the panel host through the tunnel",
		"the egress forwarder on the landing machine is not running, the tunnel is down, or the SOCKS5 port is wrong; deploy the egress (or the binding) and try again",
		"did not answer a SOCKS5 handshake, or the account/password was rejected — the egress unit may be an old one with different credentials; redeploy it",
	)
}
