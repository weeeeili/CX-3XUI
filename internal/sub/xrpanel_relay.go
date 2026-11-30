// XRPanel relay hook (internal/sub/xrpanel_relay.go).
//
// Minimal wiring only: the original generators (getSubs, GetClash, GetJson)
// are untouched. These wrappers call the original generator first and then
// run the result through xrpanel.ReplaceSubscriptionBody, which rewrites
// every node address to its relay entry address (port unchanged by default).
// The subscription URL itself never changes.
//
// The link tab consumes RelaySubscriptionResult.Links: each entry carries
// Replaced and Via ("whole-server" | "single-port" | "socks5"), so the UI
// can show replaced=true and via=<kind> per link. Frontend wiring for that
// tab is out of scope for this file (no frontend changes in this task).
package sub

import (
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/xrpanel"
)

// relayLinksForTab builds the per-link replaced/via annotations for the
// link tab from the same raw link list the base64 subscription uses, so all
// three formats report identical annotations. The body itself is unaffected
// if this lookup fails.

// RelaySubscriptionResult is one generated subscription plus per-link
// replacement annotations for the link tab.
type RelaySubscriptionResult struct {
	Body   string                     `json:"body"`
	Format xrpanel.SubscriptionFormat `json:"format"`
	Links  []xrpanel.LinkResult       `json:"links"`
}

// BuildSubscriptionWithRelay generates a subscription for subId in the
// requested format ("base64", "clash" or "sing-box") and applies the relay
// mapping. clashSvc / jsonSvc may be nil when only "base64" is requested.
// It returns an error for an unknown format; when no mapping matches, the
// body is returned unchanged with all Links marked Replaced=false.
func BuildSubscriptionWithRelay(subSvc *SubService, clashSvc *SubClashService, jsonSvc *SubJsonService, subId, host, format string, cfg xrpanel.RelayConfig) (RelaySubscriptionResult, error) {
	switch xrpanel.SubscriptionFormat(strings.ToLower(strings.TrimSpace(format))) {
	case xrpanel.FormatBase64, "":
		links, _, _, _, err := subSvc.GetSubs(subId, host)
		if err != nil {
			return RelaySubscriptionResult{}, err
		}
		results := xrpanel.ReplaceLinks(links, cfg)
		rewritten := make([]string, len(results))
		for i, r := range results {
			rewritten[i] = r.Link
		}
		body := base64.StdEncoding.EncodeToString([]byte(strings.Join(rewritten, "\n")))
		return RelaySubscriptionResult{Body: body, Format: xrpanel.FormatBase64, Links: results}, nil
	case xrpanel.FormatClash:
		if clashSvc == nil {
			return RelaySubscriptionResult{}, fmt.Errorf("xrpanel: clash service is nil, cannot build clash subscription")
		}
		clashSub, _, err := clashSvc.GetClash(subId, host)
		if err != nil {
			return RelaySubscriptionResult{}, err
		}
		body, _ := xrpanel.ReplaceSubscriptionBody(clashSub, xrpanel.FormatClash, cfg)
		links, _ := relayLinksForTab(subSvc, subId, host, cfg)
		return RelaySubscriptionResult{Body: body, Format: xrpanel.FormatClash, Links: links}, nil
	case xrpanel.FormatSingBox:
		if jsonSvc == nil {
			return RelaySubscriptionResult{}, fmt.Errorf("xrpanel: sing-box json service is nil, cannot build sing-box subscription")
		}
		jsonSub, _, err := jsonSvc.GetJson(subId, host, false)
		if err != nil {
			return RelaySubscriptionResult{}, err
		}
		body, _ := xrpanel.ReplaceSubscriptionBody(jsonSub, xrpanel.FormatSingBox, cfg)
		links, _ := relayLinksForTab(subSvc, subId, host, cfg)
		return RelaySubscriptionResult{Body: body, Format: xrpanel.FormatSingBox, Links: links}, nil
	default:
		return RelaySubscriptionResult{}, fmt.Errorf("xrpanel: unknown subscription format %q (want base64, clash or sing-box)", format)
	}
}

// RelayConfigFromDB loads the live replacement policy from the panel
// database (stored XRRelayConfig row + deployed bindings/rules). It
// never errors on a missing table or row: it returns the default
// (auto-replace on, no mappings) so a subscription is always served.
func RelayConfigFromDB() xrpanel.RelayConfig {
	db := database.GetDB()
	if db == nil {
		return xrpanel.RelayConfig{AutoReplace: true}
	}
	// LoadRelayConfig already fails open on a missing DB/tables.
	return xrpanel.LoadRelayConfig(db)
}

// ApplyRelayToBody rewrites one generated subscription body through the
// live relay policy. It is fail-open by design: when replacement is
// off, or the policy cannot be loaded, the original body is returned
// unchanged and the caller serves it as-is.
func ApplyRelayToBody(body string, format xrpanel.SubscriptionFormat) string {
	cfg := RelayConfigFromDB()
	if !cfg.AutoReplace {
		return body
	}
	out, _ := xrpanel.ReplaceSubscriptionBody(body, format, cfg)
	return out
}
func relayLinksForTab(subSvc *SubService, subId, host string, cfg xrpanel.RelayConfig) ([]xrpanel.LinkResult, error) {
	links, _, _, _, err := subSvc.GetSubs(subId, host)
	if err != nil {
		return nil, err
	}
	return xrpanel.ReplaceLinks(links, cfg), nil
}
