// Package xrpanel — subscription relay-address replacement (subreplace.go).
//
// The panel and the relay bindings live in the same database. At subscription
// generation time the panel reads the relay mapping and rewrites every node
// address in the subscription to the relay entry address. The subscription
// URL itself never changes, and by default the port never changes either:
// only the host is swapped.
//
//   - RelayConfig.AutoReplace=false disables the rewrite entirely.
//   - RelayConfig.DisplayAddressOverride, when set, wins over every mapping
//     (the admin's manual display address).
//   - RelayMapping.EntryPort, when non-zero, overrides the port; zero keeps
//     the original port (the required default).
//
// All functions here are pure string/struct transforms — no DB, no network —
// so they are unit-testable in isolation. internal/sub/xrpanel_relay.go wires
// them into the real subscription generators.
package xrpanel

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// RelayKind marks how a node is reached through the relay.
type RelayKind string

const (
	// RelayWholeServer: the whole landing server exits via the relay; the
	// relay is the entry for every port (address changes, port stays).
	RelayWholeServer RelayKind = "whole-server"
	// RelaySinglePort: one port-forward rule (relay listen port -> landing
	// service port). Set EntryPort to the relay listen port when it differs.
	RelaySinglePort RelayKind = "single-port"
	// RelaySOCKS5: the relay is a SOCKS5 landing; subscription nodes point
	// at the SOCKS5 entry.
	RelaySOCKS5 RelayKind = "socks5"
)

// RelayMapping maps one landing node address to its relay entry address.
type RelayMapping struct {
	// NodeAddress is the real landing node address as it appears in links
	// (IP or domain, no port, no scheme).
	NodeAddress string `json:"nodeAddress"`
	// RelayAddress is the relay entry address that replaces it.
	RelayAddress string `json:"relayAddress"`
	// EntryPort, when non-zero, replaces the port too. Zero (default) keeps
	// the original port.
	EntryPort int `json:"entryPort,omitempty"`
	// TargetPort, when non-zero, restricts the mapping to links whose
	// service port equals it. This is what stops a single-port rule for
	// e.g. 59596 from also rewriting a 443 link on the same landing
	// server. Zero (default, and always for whole-server bindings)
	// matches any port.
	TargetPort int `json:"targetPort,omitempty"`
	// Kind labels the replacement for the link tab (via=...).
	Kind RelayKind `json:"kind"`
	// Enabled mappings only; a disabled binding never rewrites.
	Enabled bool `json:"enabled"`
}

// RelayConfig is the per-subscription replacement policy.
type RelayConfig struct {
	// AutoReplace is the master switch. False = return links untouched.
	AutoReplace bool `json:"autoReplace"`
	// DisplayAddressOverride, when non-empty, replaces every mapped node
	// address and takes priority over Mappings.
	DisplayAddressOverride string `json:"displayAddressOverride,omitempty"`
	// PanelDomain, when set, is the single address used for every
	// whole-server / single-port mapping instead of each relay's own
	// address (see relay_config.go). DisplayAddressOverride still wins.
	PanelDomain string `json:"panelDomain,omitempty"`
	// Mappings is the relay table (node -> relay entry).
	Mappings []RelayMapping `json:"mappings,omitempty"`
}

// LinkResult is one subscription link plus its replacement annotation for
// the link tab: replaced=true and via=<kind> when rewritten.
type LinkResult struct {
	Link     string    `json:"link"`
	Replaced bool      `json:"replaced"`
	Via      RelayKind `json:"via,omitempty"`
	// OriginalAddress is the pre-replacement node address ("" if untouched).
	OriginalAddress string `json:"originalAddress,omitempty"`
}

// NodeRef is one node endpoint for ApplyRelayMapping.
type NodeRef struct {
	Address  string    `json:"address"`
	Port     int       `json:"port"`
	Replaced bool      `json:"replaced"`
	Via      RelayKind `json:"via,omitempty"`
}

// Binding is the stored relay binding shape the DB layer hands over.
// internal/xrpanel does not own the relay tables (another module does); this
// struct is the handover shape so ApplyRelayMapping never depends on that
// module's types.
type Binding struct {
	NodeAddress  string
	RelayAddress string
	EntryPort    int
	// TargetPort restricts the mapping to one service port (single-port
	// rules); 0 matches any port (whole-server bindings).
	TargetPort int
	Kind       RelayKind
	Enabled    bool
}

// MappingsFromBindings converts stored bindings into replacement mappings,
// dropping disabled bindings and entries with an empty relay address.
func MappingsFromBindings(bindings []Binding) []RelayMapping {
	out := make([]RelayMapping, 0, len(bindings))
	for _, b := range bindings {
		if !b.Enabled || strings.TrimSpace(b.NodeAddress) == "" || strings.TrimSpace(b.RelayAddress) == "" {
			continue
		}
		kind := b.Kind
		if kind == "" {
			kind = RelayWholeServer
		}
		out = append(out, RelayMapping{NodeAddress: b.NodeAddress, RelayAddress: b.RelayAddress, EntryPort: b.EntryPort, TargetPort: b.TargetPort, Kind: kind, Enabled: true})
	}
	return out
}

// ApplyRelayMapping rewrites a batch of node endpoints through the mappings.
// Address is replaced, port is kept unless the mapping sets EntryPort.
// Nodes with no matching mapping are returned unchanged.
func ApplyRelayMapping(nodes []NodeRef, bindings []Binding) []NodeRef {
	mappings := MappingsFromBindings(bindings)
	out := make([]NodeRef, len(nodes))
	copy(out, nodes)
	for i := range out {
		for _, mp := range mappings {
			if !strings.EqualFold(out[i].Address, mp.NodeAddress) {
				continue
			}
			out[i].Address = mp.RelayAddress
			if mp.EntryPort != 0 {
				out[i].Port = mp.EntryPort
			}
			out[i].Replaced = true
			out[i].Via = mp.Kind
			break
		}
	}
	return out
}

// lookup returns the mapping for an address (and, when known, its service
// port), honouring the manual override. A mapping with TargetPort set only
// matches links on that service port; port 0 (unknown / not present in
// the link) matches only mappings without a TargetPort, so a single-port
// rule can never claim a link it does not know the port of.
func (c RelayConfig) lookup(addr string, port int) (RelayMapping, bool) {
	if !c.AutoReplace {
		return RelayMapping{}, false
	}
	if ov := strings.TrimSpace(c.DisplayAddressOverride); ov != "" {
		return RelayMapping{NodeAddress: addr, RelayAddress: ov, Kind: RelayWholeServer, Enabled: true}, true
	}
	for _, mp := range c.Mappings {
		if !mp.Enabled {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(mp.NodeAddress), strings.TrimSpace(addr)) {
			continue
		}
		if mp.TargetPort != 0 && port != mp.TargetPort {
			continue
		}
		return mp, true
	}
	return RelayMapping{}, false
}

// ReplaceSubAddress rewrites the node address inside one share link (or one
// line of a subscription). It handles vless/vmess/trojan/ss/hysteria2/
// tuic URIs, vmess base64-JSON payloads, and leaves anything unparseable
// untouched. It returns the (possibly unchanged) link, whether it was
// replaced, and the relay kind used.
func ReplaceSubAddress(link string, cfg RelayConfig) (string, bool, RelayKind) {
	link = strings.TrimSpace(link)
	if link == "" || !cfg.AutoReplace {
		return link, false, ""
	}
	if strings.HasPrefix(link, "vmess://") {
		return replaceVmessLink(link, cfg)
	}
	return replaceURIHost(link, cfg)
}

// ReplaceLink is ReplaceSubAddress with the LinkResult annotation attached.
func ReplaceLink(link string, cfg RelayConfig) LinkResult {
	origAddr := LinkHost(link)
	out, replaced, via := ReplaceSubAddress(link, cfg)
	res := LinkResult{Link: out, Replaced: replaced, Via: via}
	if replaced {
		res.OriginalAddress = origAddr
	}
	return res
}

// ReplaceLinks rewrites a whole link list (the raw subscription lines).
func ReplaceLinks(links []string, cfg RelayConfig) []LinkResult {
	out := make([]LinkResult, len(links))
	for i, l := range links {
		out[i] = ReplaceLink(l, cfg)
	}
	return out
}

// LinkHost extracts the host part of a share link ("" when unparseable).
// vmess links are decoded first.
func LinkHost(link string) string {
	link = strings.TrimSpace(link)
	if strings.HasPrefix(link, "vmess://") {
		payload := strings.TrimPrefix(link, "vmess://")
		raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(payload, "="))
		if err != nil {
			raw, err = base64.StdEncoding.DecodeString(payload)
			if err != nil {
				return ""
			}
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			return ""
		}
		if add, _ := obj["add"].(string); add != "" {
			return add
		}
		return ""
	}
	u, err := url.Parse(link)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Hostname()
}

func replaceVmessLink(link string, cfg RelayConfig) (string, bool, RelayKind) {
	payload := strings.TrimPrefix(link, "vmess://")
	// Strip any #remark: it is not part of the base64 payload.
	remark := ""
	if i := strings.Index(payload, "#"); i >= 0 {
		remark, payload = payload[i:], payload[:i]
	}
	raw, err := decodeB64(payload)
	if err != nil {
		return link, false, ""
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return link, false, ""
	}
	add, _ := obj["add"].(string)
	if add == "" {
		return link, false, ""
	}
	linkPort := 0
	if pf, ok := obj["port"].(float64); ok {
		linkPort = int(pf)
	}
	mp, ok := cfg.lookup(add, linkPort)
	if !ok {
		return link, false, ""
	}
	obj["add"] = mp.RelayAddress
	if mp.EntryPort != 0 {
		obj["port"] = mp.EntryPort
	}
	// Keep the original port field type (number) — only EntryPort changes it.
	nb, err := json.Marshal(obj)
	if err != nil {
		return link, false, ""
	}
	return "vmess://" + base64.StdEncoding.EncodeToString(nb) + remark, true, mp.Kind
}

// replaceURIHost rewrites the host in scheme://[userinfo@]host[:port]/... URIs.
// Shadowsocks links whose userinfo is base64 (no literal @) are handled by
// parsing from the right: the host is after the LAST '@' before the first
// '/' or '?' — for a fully-base64 ss:// link there is no '@' at all and the
// whole body is base64, which we decode, rewrite and re-encode.
func replaceURIHost(link string, cfg RelayConfig) (string, bool, RelayKind) {
	if strings.HasPrefix(link, "ss://") {
		if out, replaced, via, handled := replaceSSLink(link, cfg); handled {
			return out, replaced, via
		}
	}
	schemeEnd := strings.Index(link, "://")
	if schemeEnd < 0 {
		return link, false, ""
	}
	rest := link[schemeEnd+3:]
	// authority ends at first '/', '?' or '#'.
	end := len(rest)
	for _, c := range []string{"/", "?", "#"} {
		if i := strings.Index(rest, c); i >= 0 && i < end {
			end = i
		}
	}
	authority := rest[:end]
	suffix := rest[end:]
	// userinfo is everything up to the LAST '@'.
	hostport := authority
	userinfo := ""
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		userinfo, hostport = authority[:i+1], authority[i+1:]
	}
	host, port, hasPort := splitHostPortKeep(hostport)
	if host == "" {
		return link, false, ""
	}
	linkPort := 0
	if hasPort {
		if n, err := strconv.Atoi(strings.TrimSpace(port)); err == nil {
			linkPort = n
		}
	}
	mp, ok := cfg.lookup(host, linkPort)
	if !ok {
		return link, false, ""
	}
	newHostport := mp.RelayAddress
	if hasPort {
		p := port
		if mp.EntryPort != 0 {
			p = strconv.Itoa(mp.EntryPort)
		}
		newHostport += ":" + p
	} else if mp.EntryPort != 0 {
		newHostport += ":" + strconv.Itoa(mp.EntryPort)
	}
	return link[:schemeEnd+3] + userinfo + newHostport + suffix, true, mp.Kind
}

func replaceSSLink(link string, cfg RelayConfig) (out string, replaced bool, via RelayKind, handled bool) {
	body := strings.TrimPrefix(link, "ss://")
	remark := ""
	if i := strings.Index(body, "#"); i >= 0 {
		remark, body = body[i:], body[:i]
	}
	if strings.Contains(body, "@") {
		return "", false, "", false // handled by replaceURIHost
	}
	raw, err := decodeB64(body)
	if err != nil {
		return link, false, "", true
	}
	// Fully-base64 form: method:password@host:port
	text := string(raw)
	at := strings.LastIndex(text, "@")
	if at < 0 {
		return link, false, "", true
	}
	hostport := text[at+1:]
	host, port, hasPort := splitHostPortKeep(hostport)
	linkPort := 0
	if hasPort {
		if n, err := strconv.Atoi(strings.TrimSpace(port)); err == nil {
			linkPort = n
		}
	}
	mp, ok := cfg.lookup(host, linkPort)
	if !ok {
		return link, false, "", true
	}
	newHostport := mp.RelayAddress
	if hasPort {
		p := port
		if mp.EntryPort != 0 {
			p = strconv.Itoa(mp.EntryPort)
		}
		newHostport += ":" + p
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(text[:at+1] + newHostport))
	return "ss://" + encoded + remark, true, mp.Kind, true
}

func splitHostPortKeep(hostport string) (host, port string, hasPort bool) {
	// IPv6 [::1]:port — keep brackets on the host.
	if strings.HasPrefix(hostport, "[") {
		if i := strings.Index(hostport, "]"); i >= 0 {
			host = hostport[:i+1]
			if len(hostport) > i+1 && hostport[i+1] == ':' {
				return host, hostport[i+2:], true
			}
			return host, "", false
		}
	}
	if i := strings.LastIndex(hostport, ":"); i >= 0 {
		return hostport[:i], hostport[i+1:], true
	}
	return hostport, "", false
}

func decodeB64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if raw, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return raw, nil
	}
	if raw, err := base64.URLEncoding.DecodeString(s); err == nil {
		return raw, nil
	}
	if raw, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return raw, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// SubscriptionFormat selects the body rewrite used by ReplaceSubscriptionBody.
type SubscriptionFormat string

const (
	// FormatBase64 is the classic base64 lines subscription.
	FormatBase64 SubscriptionFormat = "base64"
	// FormatClash is Clash / Mihomo YAML.
	FormatClash SubscriptionFormat = "clash"
	// FormatSingBox is sing-box JSON.
	FormatSingBox SubscriptionFormat = "sing-box"
)

// ReplaceSubscriptionBody rewrites every node address inside a whole
// subscription body according to format. Base64 bodies are decoded, each
// line rewritten, and re-encoded; Clash YAML rewrites `server:` values;
// sing-box JSON rewrites outbound "server" fields. Unparseable bodies are
// returned unchanged.
func ReplaceSubscriptionBody(body string, format SubscriptionFormat, cfg RelayConfig) (string, []LinkResult) {
	if !cfg.AutoReplace {
		return body, nil
	}
	// Preserve a trailing newline: subscription bodies are line lists
	// and callers (e.g. the Incy routing line) rely on the body ending
	// with one. The rewriters below join lines without it.
	trailingNL := strings.HasSuffix(body, "\n")
	switch format {
	case FormatClash:
		out := replaceClashBody(body, cfg)
		if trailingNL && !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		return out, nil
	case FormatSingBox:
		return replaceSingBoxBody(body, cfg), nil
	default: // base64 (also covers plain link lists)
		out, results := replaceBase64Body(body, cfg)
		if trailingNL && !strings.HasSuffix(out, "\n") {
			// Only for the plain-list shape: a base64 body must stay
			// valid base64, so re-append only when the output is not
			// base64-encoded (i.e. the input was a plain link list).
			if _, err := decodeB64(strings.TrimSpace(out)); err != nil {
				out += "\n"
			}
		}
		return out, results
	}
}

func replaceBase64Body(body string, cfg RelayConfig) (string, []LinkResult) {
	trimmed := strings.TrimSpace(body)
	raw, err := decodeB64(trimmed)
	var lines []string
	if err != nil {
		// Not base64 — treat as a plain newline-separated link list.
		lines = strings.Split(trimmed, "\n")
		results := ReplaceLinks(lines, cfg)
		out := make([]string, len(results))
		for i, r := range results {
			out[i] = r.Link
		}
		return strings.Join(out, "\n"), results
	}
	lines = strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	results := ReplaceLinks(lines, cfg)
	out := make([]string, len(results))
	for i, r := range results {
		out[i] = r.Link
	}
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(out, "\n"))), results
}

var clashServerLine = regexp.MustCompile(`^(\s*server:\s*)(.+?)\s*$`)
var clashPortLine = regexp.MustCompile(`^(\s*port:\s*)(\d+)\s*$`)
var clashProxyStart = regexp.MustCompile(`^\s*-\s+\S`)

// replaceClashBody rewrites `server:` values that match a mapping, and —
// when the mapping sets EntryPort — the `port:` value of the same proxy
// entry. Only lines inside proxy entries carry `server:` in Clash output;
// other `server:` keys (e.g. DNS nameserver) do not match a node address
// and are left alone because lookup fails. A single-port mapping only
// claims an entry whose port equals its TargetPort, so one rule cannot
// rewrite a different service on the same landing server.
func replaceClashBody(body string, cfg RelayConfig) string {
	lines := strings.Split(body, "\n")
	// First pass: rewrite server lines, remembering each entry's mapping.
	pendingPort := make(map[int]RelayMapping) // line index of server: -> mapping
	for i, line := range lines {
		m := clashServerLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		val := strings.Trim(m[2], `"'`)
		// The entry's service port is the first `port:` line after this
		// server line, before the next proxy entry starts.
		entryPort := 0
		for j := i + 1; j < len(lines); j++ {
			if clashProxyStart.MatchString(lines[j]) {
				break
			}
			if pm := clashPortLine.FindStringSubmatch(lines[j]); pm != nil {
				if n, err := strconv.Atoi(pm[2]); err == nil {
					entryPort = n
				}
				break
			}
		}
		mp, ok := cfg.lookup(val, entryPort)
		if !ok {
			continue
		}
		lines[i] = m[1] + mp.RelayAddress
		if mp.EntryPort != 0 {
			pendingPort[i] = mp
		}
	}
	// Second pass: rewrite the port line of each claimed entry.
	for serverIdx, mp := range pendingPort {
		for j := serverIdx + 1; j < len(lines); j++ {
			if clashProxyStart.MatchString(lines[j]) {
				break
			}
			if pm := clashPortLine.FindStringSubmatch(lines[j]); pm != nil {
				lines[j] = pm[1] + strconv.Itoa(mp.EntryPort)
				break
			}
		}
	}
	return strings.Join(lines, "\n")
}

// replaceSingBoxBody rewrites outbound "server" fields that match a mapping,
// preserving every other field. It walks the JSON generically so template
// changes in the sing-box generator do not break the rewrite.
func replaceSingBoxBody(body string, cfg RelayConfig) string {
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		return body
	}
	outbounds, _ := doc["outbounds"].([]any)
	for _, ob := range outbounds {
		m, _ := ob.(map[string]any)
		if m == nil {
			continue
		}
		server, _ := m["server"].(string)
		if server == "" {
			continue
		}
		linkPort := 0
		if pf, ok := m["server_port"].(float64); ok {
			linkPort = int(pf)
		}
		mp, ok := cfg.lookup(server, linkPort)
		if !ok {
			continue
		}
		m["server"] = mp.RelayAddress
		if mp.EntryPort != 0 {
			m["server_port"] = mp.EntryPort
		}
	}
	// Also rewrite nested "outbounds" inside selector/urltest groups? Those
	// reference outbound tags, not servers, so there is nothing to do.
	nb, err := json.Marshal(doc)
	if err != nil {
		return body
	}
	return string(nb)
}

// ErrNoRelayMapping is a sentinel for callers that want to distinguish
// "no mapping matched" from a hard error; Replace* functions never return
// it as an error — they return links unchanged instead.
var ErrNoRelayMapping = fmt.Errorf("xrpanel: no relay mapping matched this address")
