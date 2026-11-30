package xrpanel

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
)

// ReplaceSubscriptionAddress rewrites the connection address of one
// subscription share link to newAddr, keeping the original port and every
// other parameter untouched. Supported schemes: vless, trojan,
// hysteria2, ss, socks, http(s) and vmess (base64 JSON payload, "add"
// field). Links that do not parse, or use an unknown scheme, are returned
// unchanged — a bad link must never become a different bad link.
//
// This is the pure function the subscription layer uses when a node is
// behind a relay: the client keeps its original port and only the address
// changes to the relay entry (e.g. w07.ccwu.cc:59596 becomes
// 72.249.207.160:59596).
func ReplaceSubscriptionAddress(link, newAddr string) string {
	if strings.TrimSpace(link) == "" || strings.TrimSpace(newAddr) == "" {
		return link
	}
	scheme, _, ok := strings.Cut(link, "://")
	if !ok {
		return link
	}
	if scheme == "vmess" {
		return replaceVmessAddress(link, newAddr)
	}
	switch scheme {
	case "vless", "trojan", "hysteria2", "ss", "socks", "http", "https", "tuic", "wireguard":
	default:
		return link
	}
	u, err := url.Parse(link)
	if err != nil || u.Host == "" {
		return link
	}
	host := u.Hostname()
	if host == "" {
		return link
	}
	port := u.Port()
	if port != "" {
		u.Host = newAddr + ":" + port
	} else {
		u.Host = newAddr
	}
	return u.String()
}

func replaceVmessAddress(link, newAddr string) string {
	raw := strings.TrimPrefix(link, "vmess://")
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		decoded, err = base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return link
		}
	}
	var payload map[string]any
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return link
	}
	payload["add"] = newAddr
	out, err := json.Marshal(payload)
	if err != nil {
		return link
	}
	return "vmess://" + base64.RawURLEncoding.EncodeToString(out)
}

// ReplaceSubscriptionAddresses rewrites every link in a subscription to
// the relay entry address.
func ReplaceSubscriptionAddresses(links []string, newAddr string) []string {
	out := make([]string, len(links))
	for i, l := range links {
		out[i] = ReplaceSubscriptionAddress(l, newAddr)
	}
	return out
}
