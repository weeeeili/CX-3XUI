// SOCKS5 by Xray routing (option A): instead of a standalone gost
// listener on the relay, a deployed SOCKS5 relay is one socks outbound
// plus one routing rule in the panel host's own Xray config — the same
// shape an operator used to build by hand in 3X-UI (socks outbound +
// routing rule user+inboundTag -> outbound). The phone keeps importing
// its normal VMess/VLESS node; that client's traffic through that
// inbound leaves via the landing SOCKS5, so the exit IP is the landing.
//
// The outbound + rule are DERIVED from the xr_socks5_relays rows at
// config-build time (GetXrayConfig calls InjectSocks5Egress), not
// stored in the Xray template: deploying marks the row deployed and
// reloads Xray, cancelling marks it pending and reloads Xray, and the
// rule appears/disappears with the row. Injection is idempotent by
// tag: any existing outbound/rule carrying an xr-socks5-<id> tag is
// dropped before the fresh one is added, so rebuilding the config
// twice never duplicates anything.
//
// Only rows whose relay IS this panel host are injected: a relay on
// another server cannot be routed by this host's Xray, and DeploySocks5
// refuses those rows. Rows with a non-local relay are skipped here
// (with a warning) instead of silently routing the wrong traffic.

package xrpanel

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/gorm"
)

// Socks5OutboundTag is the Xray outbound tag for a SOCKS5 relay row.
// Namespaced so it never collides with an admin's own outbound tags.
func Socks5OutboundTag(id int) string {
	return fmt.Sprintf("xr-socks5-%d", id)
}

// isLocalServer reports whether a server record points at this panel
// host: loopback, one of this machine's interface addresses, its
// hostname, or a domain that resolves to one of its addresses. The
// SOCKS5-by-routing flow only supports a relay on the panel host, so
// DeploySocks5 refuses anything else.
func isLocalServer(address string) bool {
	a := strings.TrimSpace(address)
	if a == "" {
		return false
	}
	if a == "localhost" || a == "::1" || strings.HasPrefix(a, "127.") {
		return true
	}
	if h, err := os.Hostname(); err == nil && a == h {
		return true
	}
	local := localIPs()
	if _, ok := local[a]; ok {
		return true
	}
	if net.ParseIP(a) != nil {
		return false
	}
	// A domain name: resolve it and compare against the local addresses.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupHost(ctx, a)
	if err != nil {
		return false
	}
	for _, ip := range ips {
		if _, ok := local[ip]; ok {
			return true
		}
	}
	return false
}

// localIPs returns this machine's interface addresses as a set.
func localIPs() map[string]struct{} {
	out := make(map[string]struct{})
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, ia := range addrs {
		var ip net.IP
		switch v := ia.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil {
			out[ip.String()] = struct{}{}
		}
	}
	return out
}

// resolveSocks5RouteDB resolves what one SOCKS5 relay row routes: the
// client email (routing "user"), the inbound tag (routing
// "inboundTag") and the decrypted SOCKS5 password for the outbound
// settings. It fails clearly when the client or inbound is gone or
// the inbound has no tag.
func resolveSocks5RouteDB(db *gorm.DB, row *XRSocks5Relay) (email, inboundTag, password string, err error) {
	var client model.ClientRecord
	if err := db.First(&client, row.ClientID).Error; err != nil {
		return "", "", "", fmt.Errorf("client %d not found: %w", row.ClientID, err)
	}
	var ib model.Inbound
	if err := db.First(&ib, row.InboundID).Error; err != nil {
		return "", "", "", fmt.Errorf("inbound %d not found: %w", row.InboundID, err)
	}
	tag := strings.TrimSpace(ib.Tag)
	if tag == "" {
		return "", "", "", fmt.Errorf("inbound %d has no tag", row.InboundID)
	}
	pw, err := DecryptSecret(row.PasswordEncrypted)
	if err != nil {
		return "", "", "", fmt.Errorf("cannot decrypt SOCKS5 password: %w", err)
	}
	return strings.TrimSpace(client.Email), tag, pw, nil
}

// resolveSocks5Route is the Service version of resolveSocks5RouteDB.
func (s *Service) resolveSocks5Route(row *XRSocks5Relay) (email, inboundTag, password string, err error) {
	return resolveSocks5RouteDB(s.DB, row)
}

// InjectSocks5Egress appends one socks outbound per deployed SOCKS5
// relay (relay on this panel host only) and prepends the matching
// routing rule {type: field, user: [email], inboundTag: [tag],
// outboundTag: xr-socks5-<id>} ahead of the template's own rules, so
// it wins over the catch-all. It is called from GetXrayConfig, after
// the other synthetic injectors.
//
// Fail-soft by design, like the other injectors in xray.go: a missing
// table, an unparsable section or a single unresolvable row only logs
// a warning and skips that row — it must never break building the
// panel's Xray config. (DeploySocks5 resolves the same row fail-hard
// before marking it deployed, so a deployed row is expected to inject.)
func InjectSocks5Egress(cfg *xray.Config, db *gorm.DB) {
	if cfg == nil || db == nil {
		return
	}
	if !db.Migrator().HasTable(&XRSocks5Relay{}) {
		return
	}
	var rows []XRSocks5Relay
	if err := db.Where("status = ?", StatusDeployed).Order("id asc").Find(&rows).Error; err != nil {
		log.Printf("xrpanel: socks5 egress injection: list deployed relays failed: %v", err)
		return
	}
	if len(rows) == 0 {
		return
	}
	var servers []XRServer
	if err := db.Find(&servers).Error; err != nil {
		log.Printf("xrpanel: socks5 egress injection: list servers failed: %v", err)
		return
	}
	byID := make(map[int]*XRServer, len(servers))
	for i := range servers {
		byID[servers[i].Id] = &servers[i]
	}

	var outbounds []any
	if len(cfg.OutboundConfigs) > 0 {
		if err := json.Unmarshal(cfg.OutboundConfigs, &outbounds); err != nil {
			log.Printf("xrpanel: socks5 egress injection: outbounds section is unparsable, skipping injection: %v", err)
			return
		}
	}
	routing := map[string]any{}
	if len(cfg.RouterConfig) > 0 {
		if err := json.Unmarshal(cfg.RouterConfig, &routing); err != nil {
			log.Printf("xrpanel: socks5 egress injection: routing section is unparsable, skipping injection: %v", err)
			return
		}
	}
	rules, _ := routing["rules"].([]any)

	// Idempotency by tag: drop any previous outbound/rule carrying one
	// of our tags before adding the fresh ones, so rebuilding the
	// config twice (or deploying twice) never duplicates anything.
	for _, row := range rows {
		tag := Socks5OutboundTag(row.Id)
		outbounds = dropOutboundWithTag(outbounds, tag)
		rules = dropRuleWithOutboundTag(rules, tag)
	}

	var newOutbounds []any
	var newRules []any
	for _, row := range rows {
		relay := byID[row.RelayID]
		if relay == nil {
			log.Printf("xrpanel: socks5 egress injection: relay %d for SOCKS5 relay %d not found, skipping", row.RelayID, row.Id)
			continue
		}
		if !isLocalServer(relay.Address) {
			log.Printf("xrpanel: socks5 egress injection: relay %q for SOCKS5 relay %d is not this panel host, skipping (Xray routing only supports a local relay)", relay.Name, row.Id)
			continue
		}
		email, inboundTag, password, err := resolveSocks5RouteDB(db, &row)
		if err != nil {
			log.Printf("xrpanel: socks5 egress injection: SOCKS5 relay %d unresolvable, skipping: %v", row.Id, err)
			continue
		}
		tag := Socks5OutboundTag(row.Id)
		newOutbounds = append(newOutbounds, map[string]any{
			"tag":      tag,
			"protocol": "socks",
			"settings": map[string]any{
				"servers": []any{map[string]any{
					"address": strings.TrimSpace(row.SocksIP),
					"port":    row.SocksPort,
					"users": []any{map[string]any{
						"user": row.Username,
						"pass": password,
					}},
				}},
			},
		})
		newRules = append(newRules, map[string]any{
			"type":        "field",
			"user":        []any{email},
			"inboundTag":  []any{inboundTag},
			"outboundTag": tag,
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
		log.Printf("xrpanel: socks5 egress injection: failed to rebuild outbounds section, skipping injection: %v", err)
		return
	}
	cfg.OutboundConfigs = json_util.RawMessage(combined)

	routing["rules"] = append(newRules, rules...)
	newRouting, err := json.Marshal(routing)
	if err != nil {
		log.Printf("xrpanel: socks5 egress injection: failed to rebuild routing section, skipping injection: %v", err)
		return
	}
	cfg.RouterConfig = json_util.RawMessage(newRouting)
}

func dropOutboundWithTag(outbounds []any, tag string) []any {
	kept := outbounds[:0]
	for _, o := range outbounds {
		if m, ok := o.(map[string]any); ok {
			if t, _ := m["tag"].(string); t == tag {
				continue
			}
		}
		kept = append(kept, o)
	}
	return kept
}

func dropRuleWithOutboundTag(rules []any, tag string) []any {
	kept := rules[:0]
	for _, r := range rules {
		if m, ok := r.(map[string]any); ok {
			if t, _ := m["outboundTag"].(string); t == tag {
				continue
			}
		}
		kept = append(kept, r)
	}
	return kept
}
