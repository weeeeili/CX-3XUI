// Package xrpanel — remote inbound deploy (remote_inbound.go).
//
// An inbound created in the panel normally runs on the panel host's own
// Xray. When the operator picks an XRPanel server in the add-inbound
// form, the inbound is instead served by a standalone core on that
// server, over the panel's existing XRPanel SSH (SystemSSHRunner,
// ControlMaster reuse, AES-encrypted credentials, never echoed back):
//
//   - Xray protocols: /etc/xrpanel/inbounds/<inboundId>.json plus a
//     systemd unit xrpanel-inbound-<inboundId> running
//     `xray run -config <file>` (binary resolved as `command -v xray`
//     else /usr/local/x-ui/bin/xray-linux-amd64, which is where 3x-ui
//     actually installs it, else /usr/local/x-ui/bin/xray).
//     The unit's ExecStart is the resolved absolute path: systemd
//     does not expand shell $(...) in ExecStart, so writing the
//     substitution there fails with 203/EXEC. The deploy script
//     resolves BIN first and writes the unit with an unquoted
//     heredoc so $BIN expands at deploy time.
//   - Hysteria2: sing-box core, same layout, `sing-box run -c <file>`.
//
// The unit is deliberately standalone: it never touches the target's
// own 3x-ui/Xray config, so a remote deploy cannot clobber the target
// panel's inbounds, and cancelling it only removes the XRPanel files.
// A remote deploy is recorded in xr_remote_inbounds (status + full
// log, same pattern as bindings/rules); a failed deploy is a hard
// error — the caller must roll the inbound back, never silently fall
// back to the panel host.
//
// TLS certificates live on the panel host, not on the target. When the
// inbound's stream settings reference certificate files, those files
// are read on the panel, base64-embedded in the deploy script, written
// to /etc/xrpanel/certs/ on the target, and the config is rewritten to
// point at the remote copies. Reality needs no certificate file.
package xrpanel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"

	"gorm.io/gorm"
)

// remoteCert is one certificate file to copy to the target: the PEM
// bytes are base64-encoded here so the deploy script can carry them
// inside a heredoc without quoting hazards.
type remoteCert struct {
	RemotePath string
	B64        string
}

// BuildRemoteInboundConfig renders a stored panel inbound into a
// standalone core config for the target server. It returns the config
// JSON, the core that must run it ("xray" or "sing-box"), and any
// certificate files that must be copied to the target first. The
// inbound's listen address is forced to 0.0.0.0: a loopback listen
// would be unreachable through the relay tunnel.
func BuildRemoteInboundConfig(ib *model.Inbound) (string, Core, []remoteCert, error) {
	if ib == nil {
		return "", "", nil, errors.New("xrpanel: nil inbound")
	}
	if ib.Port < 1 || ib.Port > 65535 {
		return "", "", nil, fmt.Errorf("xrpanel: invalid inbound port %d", ib.Port)
	}
	if ib.Protocol == model.Hysteria {
		return buildRemoteSingBoxConfig(ib)
	}
	settings, err := decodeJSONMap(ib.Settings, "settings")
	if err != nil {
		return "", "", nil, err
	}
	if clientProtocols[ib.Protocol] {
		// Fail hard on an empty clients list: a unit deployed without
		// clients handshakes but authenticates nobody (HK-1, 2026-11-28).
		// Callers that have the panel DB should use
		// BuildRemoteInboundConfigWithClients instead, which injects
		// the clients before this check runs.
		if raw, ok := settings["clients"].([]any); !ok || len(raw) == 0 {
			return "", "", nil, fmt.Errorf("xrpanel: inbound %d (%s) has no clients in settings — add a client in the panel before deploying, otherwise the remote unit handshakes but authenticates nobody", ib.Id, ib.Remark)
		}
	}
	stream, err := decodeJSONMap(ib.StreamSettings, "streamSettings")
	if err != nil {
		return "", "", nil, err
	}
	stream, certs, err := rewriteCertPaths(stream, ib.Id)
	if err != nil {
		return "", "", nil, err
	}
	inbound := map[string]any{
		"tag":            ib.Tag,
		"port":           ib.Port,
		"listen":         "0.0.0.0",
		"protocol":       string(ib.Protocol),
		"settings":       settings,
		"streamSettings": stream,
	}
	if strings.TrimSpace(ib.Sniffing) != "" {
		sniff, err := decodeJSONMap(ib.Sniffing, "sniffing")
		if err != nil {
			return "", "", nil, err
		}
		inbound["sniffing"] = sniff
	}
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  []any{inbound},
		"outbounds": []any{map[string]any{"protocol": "freedom", "tag": "direct"}},
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", "", nil, err
	}
	return string(raw), CoreXray, certs, nil
}

// clientProtocols are the Xray protocols whose settings carry a
// "clients" array. An inbound of one of these protocols with no
// clients authenticates nobody: the WS/TLS handshake passes but no
// data flows — exactly the HK-1 failure of 2026-11-28, where the
// remote config was built from ib.Settings (empty) while the panel's
// clients live in the normalized clients/client_inbounds tables.
var clientProtocols = map[model.Protocol]bool{
	model.VMESS:       true,
	model.VLESS:       true,
	model.Trojan:      true,
	model.Shadowsocks: true,
}

// BuildRemoteInboundConfigWithClients is BuildRemoteInboundConfig with
// the inbound's panel clients injected into the remote config. The
// clients are loaded from the normalized clients tables (the same
// source the local Xray config uses), not from ib.Settings, which is
// empty for inbounds created through the panel's client UI. It fails
// hard when the inbound has no clients at all, and when two clients
// share an email (Xray refuses to start: "User <email> already
// exists" — the 2026-11-28 manual fix, where two UUIDs were given
// the same hk1@example.com, crashed the unit in a restart loop).
func BuildRemoteInboundConfigWithClients(ib *model.Inbound, dbClients []model.Client) (string, Core, []remoteCert, error) {
	if ib == nil {
		return "", "", nil, errors.New("xrpanel: nil inbound")
	}
	if ib.Protocol == model.Hysteria {
		// Hysteria2's sing-box config only needs one password; the
		// first DB client wins if settings carry none.
		if len(dbClients) > 0 {
			settings, err := decodeJSONMap(ib.Settings, "settings")
			if err != nil {
				return "", "", nil, err
			}
			if firstString(settings, "password", "auth") == "" {
				if pw := firstString(map[string]any{"password": dbClients[0].Password, "auth": dbClients[0].Auth}, "password", "auth"); pw != "" {
					settings["password"] = pw
					raw, err := json.Marshal(settings)
					if err != nil {
						return "", "", nil, err
					}
					clone := *ib
					clone.Settings = string(raw)
					return buildRemoteSingBoxConfig(&clone)
				}
			}
		}
		return buildRemoteSingBoxConfig(ib)
	}
	if !clientProtocols[ib.Protocol] {
		return BuildRemoteInboundConfig(ib)
	}
	settings, err := decodeJSONMap(ib.Settings, "settings")
	if err != nil {
		return "", "", nil, err
	}
	merged, err := mergeInboundClients(ib, settings, dbClients)
	if err != nil {
		return "", "", nil, err
	}
	settings["clients"] = merged
	raw, err := json.Marshal(settings)
	if err != nil {
		return "", "", nil, err
	}
	clone := *ib
	clone.Settings = string(raw)
	return BuildRemoteInboundConfig(&clone)
}

// mergeInboundClients merges the clients embedded in settings with the
// clients loaded from the panel DB (DB wins on a shared id), dedupes by
// email (lowercased) and by id, and fails hard on an empty result or a
// duplicate email with a different identity.
func mergeInboundClients(ib *model.Inbound, settings map[string]any, dbClients []model.Client) ([]any, error) {
	merged := []any{}
	byEmail := map[string]string{} // lower(email) -> identity (id or password)
	byID := map[string]bool{}
	add := func(m map[string]any) error {
		email := strings.ToLower(strings.TrimSpace(firstString(m, "email")))
		id := firstString(m, "id", "password")
		if email == "" && id == "" {
			return fmt.Errorf("xrpanel: inbound %d (%s) has a client with neither email nor id", ib.Id, ib.Remark)
		}
		if email != "" {
			if prev, ok := byEmail[email]; ok && prev != id {
				return fmt.Errorf("xrpanel: inbound %d (%s) has duplicate client email %q — Xray refuses to start with two users on one email; give each client its own email", ib.Id, ib.Remark, email)
			}
			byEmail[email] = id
		}
		if id != "" {
			if byID[id] {
				return nil // same identity twice: keep one copy
			}
			byID[id] = true
		}
		merged = append(merged, m)
		return nil
	}
	if raw, ok := settings["clients"].([]any); ok {
		for _, c := range raw {
			if cm, ok := c.(map[string]any); ok {
				if err := add(cm); err != nil {
					return nil, err
				}
			}
		}
	}
	for _, c := range dbClients {
		if !c.Enable {
			continue
		}
		if err := add(clientToSettingsMap(c, ib.Protocol)); err != nil {
			return nil, err
		}
	}
	if len(merged) == 0 {
		return nil, fmt.Errorf("xrpanel: inbound %d (%s) has no clients — add a client in the panel before deploying, otherwise the remote unit handshakes but authenticates nobody", ib.Id, ib.Remark)
	}
	return merged, nil
}

// clientToSettingsMap renders one panel client into the Xray settings
// shape for the inbound's protocol. Only fields Xray understands are
// kept; panel-only fields (traffic limits, expiry, groups) are dropped.
func clientToSettingsMap(c model.Client, protocol model.Protocol) map[string]any {
	m := map[string]any{"email": c.Email}
	if c.ID != "" {
		m["id"] = c.ID
	}
	if c.Password != "" {
		m["password"] = c.Password
	}
	if c.Flow != "" {
		m["flow"] = c.Flow
	}
	if c.Security != "" {
		m["security"] = c.Security
	}
	if c.Auth != "" {
		m["auth"] = c.Auth
	}
	if protocol == model.VMESS {
		m["alterId"] = 0
	}
	return m
}

// loadInboundClients loads the enabled clients attached to an inbound
// from the normalized clients/client_inbounds tables — the same source
// InboundService.ListClientsForInbound uses, and the same source the
// running local Xray config is built from. The settings JSON is not
// consulted: it can hold a stale or empty UUID after a client identity
// change.
func (s *Service) loadInboundClients(inboundID int) ([]model.Client, error) {
	type joinedRow struct {
		model.ClientRecord
		FlowOverride string
	}
	var rows []joinedRow
	err := s.DB.Table("clients").
		Select("clients.*, client_inbounds.flow_override AS flow_override").
		Joins("JOIN client_inbounds ON client_inbounds.client_id = clients.id").
		Where("client_inbounds.inbound_id = ? AND clients.enable = ?", inboundID, true).
		Order("clients.id ASC").
		Find(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]model.Client, 0, len(rows))
	for i := range rows {
		c := rows[i].ToClient()
		if rows[i].FlowOverride != "" {
			c.Flow = rows[i].FlowOverride
		}
		out = append(out, *c)
	}
	return out, nil
}
func buildRemoteSingBoxConfig(ib *model.Inbound) (string, Core, []remoteCert, error) {
	settings, err := decodeJSONMap(ib.Settings, "settings")
	if err != nil {
		return "", "", nil, err
	}
	stream, err := decodeJSONMap(ib.StreamSettings, "streamSettings")
	if err != nil {
		return "", "", nil, err
	}
	password := firstString(settings, "password", "auth")
	if password == "" {
		if clients, ok := settings["clients"].([]any); ok && len(clients) > 0 {
			if cm, ok := clients[0].(map[string]any); ok {
				password = firstString(cm, "password", "auth")
			}
		}
	}
	if password == "" {
		return "", "", nil, fmt.Errorf("xrpanel: hysteria2 inbound %d has no password/auth", ib.Id)
	}
	domain := ""
	var certFile, keyFile string
	if tls, ok := stream["tlsSettings"].(map[string]any); ok {
		domain, _ = tls["serverName"].(string)
		if certs, ok := tls["certificates"].([]any); ok && len(certs) > 0 {
			if cm, ok := certs[0].(map[string]any); ok {
				certFile, _ = cm["certificateFile"].(string)
				keyFile, _ = cm["keyFile"].(string)
			}
		}
	}
	if domain == "" {
		return "", "", nil, fmt.Errorf("xrpanel: hysteria2 inbound %d needs a TLS serverName (panel domain)", ib.Id)
	}
	// Copy the panel cert to the target and point sing-box at the copy.
	certs := []remoteCert{}
	remoteCertFile := "/etc/xrpanel/certs/inbound-" + fmt.Sprint(ib.Id) + ".crt"
	remoteKeyFile := "/etc/xrpanel/certs/inbound-" + fmt.Sprint(ib.Id) + ".key"
	if certFile != "" && keyFile != "" {
		c, err := readCertFile(certFile, remoteCertFile)
		if err != nil {
			return "", "", nil, err
		}
		k, err := readCertFile(keyFile, remoteKeyFile)
		if err != nil {
			return "", "", nil, err
		}
		certs = append(certs, c, k)
		certFile, keyFile = remoteCertFile, remoteKeyFile
	}
	hcfg := Hysteria2Config{Port: ib.Port, Password: password, Domain: domain, CertFile: certFile, KeyFile: keyFile}
	entry, err := hcfg.SingBoxInbound()
	if err != nil {
		return "", "", nil, err
	}
	var entryObj any
	if err := json.Unmarshal([]byte(entry), &entryObj); err != nil {
		return "", "", nil, err
	}
	cfg := map[string]any{
		"log":       map[string]any{"level": "info"},
		"inbounds":  []any{entryObj},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", "", nil, err
	}
	return string(raw), CoreSingBox, certs, nil
}

func decodeJSONMap(raw, what string) (map[string]any, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return map[string]any{}, nil
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("xrpanel: inbound %s is not valid JSON: %w", what, err)
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, _ := m[k].(string); v != "" {
			return v
		}
	}
	return ""
}

// rewriteCertPaths copies every certificate file referenced by
// streamSettings.tlsSettings.certificates to the target (base64 in the
// deploy script) and rewrites the config to the remote paths.
func rewriteCertPaths(stream map[string]any, inboundID int) (map[string]any, []remoteCert, error) {
	tls, ok := stream["tlsSettings"].(map[string]any)
	if !ok {
		return stream, nil, nil
	}
	certs, ok := tls["certificates"].([]any)
	if !ok || len(certs) == 0 {
		return stream, nil, nil
	}
	out := []remoteCert{}
	for i, c := range certs {
		cm, ok := c.(map[string]any)
		if !ok {
			continue
		}
		certFile, _ := cm["certificateFile"].(string)
		keyFile, _ := cm["keyFile"].(string)
		if certFile == "" && keyFile == "" {
			continue
		}
		remoteCertFile := fmt.Sprintf("/etc/xrpanel/certs/inbound-%d-%d.crt", inboundID, i)
		remoteKeyFile := fmt.Sprintf("/etc/xrpanel/certs/inbound-%d-%d.key", inboundID, i)
		if certFile != "" {
			rc, err := readCertFile(certFile, remoteCertFile)
			if err != nil {
				return nil, nil, err
			}
			out = append(out, rc)
			cm["certificateFile"] = remoteCertFile
		}
		if keyFile != "" {
			rk, err := readCertFile(keyFile, remoteKeyFile)
			if err != nil {
				return nil, nil, err
			}
			out = append(out, rk)
			cm["keyFile"] = remoteKeyFile
		}
	}
	return stream, out, nil
}

func readCertFile(localPath, remotePath string) (remoteCert, error) {
	raw, err := os.ReadFile(localPath)
	if err != nil {
		return remoteCert{}, fmt.Errorf("xrpanel: cannot read certificate file %s (needed on the target server): %w", localPath, err)
	}
	if len(raw) == 0 {
		return remoteCert{}, fmt.Errorf("xrpanel: certificate file %s is empty", localPath)
	}
	return remoteCert{RemotePath: remotePath, B64: base64.StdEncoding.EncodeToString(raw)}, nil
}

// remoteInboundDeployScript builds the idempotent deploy script for one
// remote inbound: write config + certs, write the systemd unit, start
// it, open the port, and verify the unit is active.
func remoteInboundDeployScript(ib *model.Inbound, core Core, config string, certs []remoteCert) string {
	var sb strings.Builder
	sb.WriteString("set -e\n")
	sb.WriteString("mkdir -p /etc/xrpanel/inbounds /etc/xrpanel/certs\n")
	sb.WriteString("systemctl disable --now xrpanel-inbound-" + fmt.Sprint(ib.Id) + ".service 2>/dev/null || true\n")
	for _, c := range certs {
		fmt.Fprintf(&sb, "echo %s | base64 -d > %s\nchmod 600 %s\n", c.B64, c.RemotePath, c.RemotePath)
	}
	fmt.Fprintf(&sb, "cat > /etc/xrpanel/inbounds/%d.json <<'XR_EOF'\n%s\nXR_EOF\n", ib.Id, config)
	var bin, execStart string
	if core == CoreSingBox {
		bin = "sing-box"
		execStart = "$BIN run -c /etc/xrpanel/inbounds/" + fmt.Sprint(ib.Id) + ".json"
		sb.WriteString("BIN=$(command -v sing-box 2>/dev/null || echo /usr/local/x-ui/bin/sing-box-linux-amd64)\n")
		sb.WriteString("[ -x \"$BIN\" ] || BIN=/usr/local/bin/sing-box\n")
		sb.WriteString("[ -x \"$BIN\" ] || BIN=/usr/local/x-ui/bin/sing-box\n")
	} else {
		bin = "xray"
		execStart = "$BIN run -config /etc/xrpanel/inbounds/" + fmt.Sprint(ib.Id) + ".json"
		sb.WriteString("BIN=$(command -v xray 2>/dev/null || echo /usr/local/x-ui/bin/xray-linux-amd64)\n")
		sb.WriteString("[ -x \"$BIN\" ] || BIN=/usr/local/x-ui/bin/xray\n")
		sb.WriteString("[ -x \"$BIN\" ] || BIN=/usr/local/bin/xray\n")
	}
	sb.WriteString("[ -x \"$BIN\" ] || { echo \"ERROR: " + bin + " binary not found on this server (looked in PATH and the 3x-ui install path)\"; exit 1; }\n")
	// Unquoted heredoc: $BIN expands in the deploy shell, so the unit
	// gets an absolute ExecStart path. A quoted 'EOF' heredoc would
	// write the literal $BIN into the unit, and systemd would fail
	// to start it (it does not expand shell variables either).
	fmt.Fprintf(&sb, "cat > /etc/systemd/system/xrpanel-inbound-%d.service <<EOF\n[Unit]\nDescription=XRPanel remote inbound %d (%s)\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=%s\nRestart=on-failure\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\nEOF\n", ib.Id, ib.Id, ib.Remark, execStart)
	sb.WriteString("systemctl daemon-reload\n")
	// Restart, not `enable --now`: --now only starts a stopped unit, so
	// re-deploying over an already-running unit would leave the old
	// process running with the old config. Restart always applies the
	// unit file just written (and starts the unit if it was stopped).
	fmt.Fprintf(&sb, "systemctl enable xrpanel-inbound-%d.service\n", ib.Id)
	fmt.Fprintf(&sb, "systemctl restart xrpanel-inbound-%d.service\n", ib.Id)
	fmt.Fprintf(&sb, "command -v ufw >/dev/null 2>&1 && ufw allow %d/tcp 2>/dev/null || true\n", ib.Port)
	fmt.Fprintf(&sb, "command -v ufw >/dev/null 2>&1 && ufw allow %d/udp 2>/dev/null || true\n", ib.Port)
	fmt.Fprintf(&sb, "systemctl is-active --quiet xrpanel-inbound-%d.service && echo REMOTE_INBOUND_ACTIVE || (echo REMOTE_INBOUND_NOT_ACTIVE; systemctl status xrpanel-inbound-%d.service --no-pager || true; exit 1)\n", ib.Id, ib.Id)
	fmt.Fprintf(&sb, "echo REMOTE_INBOUND_DEPLOYED port=%d core=%s\n", ib.Port, core)
	return sb.String()
}

func remoteInboundCancelScript(inboundID int, port int) string {
	var sb strings.Builder
	sb.WriteString("set -e\n")
	fmt.Fprintf(&sb, "systemctl disable --now xrpanel-inbound-%d.service 2>/dev/null || true\n", inboundID)
	fmt.Fprintf(&sb, "rm -f /etc/systemd/system/xrpanel-inbound-%d.service /etc/xrpanel/inbounds/%d.json /etc/xrpanel/certs/inbound-%d*.crt /etc/xrpanel/certs/inbound-%d*.key\n", inboundID, inboundID, inboundID, inboundID)
	sb.WriteString("systemctl daemon-reload 2>/dev/null || true\n")
	fmt.Fprintf(&sb, "command -v ufw >/dev/null 2>&1 && ufw delete allow %d/tcp 2>/dev/null || true\n", port)
	fmt.Fprintf(&sb, "command -v ufw >/dev/null 2>&1 && ufw delete allow %d/udp 2>/dev/null || true\n", port)
	sb.WriteString("echo REMOTE_INBOUND_REMOVED\n")
	return sb.String()
}

// --- Service methods (deploy / cancel / lookup) ---

// CheckRemoteInboundPort rejects a port that cannot serve an inbound on
// the target server: a system port (panel 3500, subscription 2096, the
// server's SSH port, the WireGuard port), a deployed relay rule
// listen/target port, a SOCKS5 port, or another remote inbound on the
// same server. A deployed whole-server binding whose relay IS the target
// also rejects the port — unless it is in the target's reserved list
// (item 1 auto-adds every inbound port there, so a deployed inbound
// passes this check once its port is reserved; without the reservation
// the DNAT would forward the traffic to the landing before the
// target's own core ever sees it).
func (s *Service) CheckRemoteInboundPort(serverID, port, excludeInboundID int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("inbound port %d is out of range 1-65535", port)
	}
	target, err := s.GetServer(serverID)
	if err != nil {
		return fmt.Errorf("target server not found: %w", err)
	}
	if IsSystemReservedPort(target, port, DefaultWireGuardPort) {
		return fmt.Errorf("port %d is a system port on %q (panel 3500 / subscription 2096 / SSH / WireGuard) and cannot host an inbound", port, target.Name)
	}
	var rules []XRRelayRule
	if err := s.DB.Find(&rules).Error; err == nil {
		for _, r := range rules {
			if r.RelayID == serverID && r.ListenPort == port {
				return fmt.Errorf("port %d is already a relay listen port on %q", port, target.Name)
			}
			if r.LandingID == serverID && r.TargetPort == port {
				return fmt.Errorf("port %d is already a relay target port on %q", port, target.Name)
			}
		}
	}
	var socks []XRSocks5Relay
	if err := s.DB.Find(&socks).Error; err == nil {
		for _, r := range socks {
			if r.RelayID == serverID && r.SocksPort == port {
				return fmt.Errorf("port %d is already a SOCKS5 port on %q", port, target.Name)
			}
		}
	}
	var remotes []XRRemoteInbound
	if err := s.DB.Where("server_id = ?", serverID).Find(&remotes).Error; err == nil {
		for _, r := range remotes {
			if r.InboundId == excludeInboundID {
				continue
			}
			var ib model.Inbound
			if err := s.DB.First(&ib, r.InboundId).Error; err == nil && ib.Port == port {
				return fmt.Errorf("port %d is already used by another remote inbound on %q", port, target.Name)
			}
		}
	}
	var bindings []XRRelayBinding
	if err := s.DB.Where("status = ?", StatusDeployed).Find(&bindings).Error; err == nil {
		for _, b := range bindings {
			// Only whole-mode bindings DNAT: a tunnel-mode binding
			// has no DNAT chain, so its relay's ports are freely
			// usable (the old code rejected them too, which blocked
			// remote inbounds on any relay with a tunnel binding).
			if b.EffectiveMode() != BindingModeWhole {
				continue
			}
			if b.RelayID == serverID {
				reserved := false
				for _, p := range ParseReservedPorts(target.ReservedPorts) {
					if p == port {
						reserved = true
						break
					}
				}
				if !reserved {
					return fmt.Errorf("port %d on %q would be DNATed to its landing by the deployed whole-server binding — add it to %q's reserved ports first, or pick a reserved port", port, target.Name, target.Name)
				}
			}
		}
	}
	return nil
}

// ProbeTarget runs the pre-deploy checks on a target server over the
// existing SSH runner and returns a human-readable report: which core
// binary was found (and where), whether the expected core binary is
// missing, and which xrpanel-inbound-* units are still active on the
// target but no longer tracked in the panel DB (stale units — the
// 2026-11-28 case where stopping the wrong stale unit killed the live
// 21858 listener). ProbeTarget never deploys anything; it only reads.
type ProbeResult struct {
	BinaryPath string   `json:"binaryPath"`
	Core       Core     `json:"core"`
	StaleUnits []string `json:"staleUnits,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
}

// ProbeTarget checks one server for the core binary and stale units.
// core is the core the deploy needs ("xray" or "sing-box"); an empty
// core checks xray only.
func (s *Service) ProbeTarget(ctx context.Context, serverID int, core Core) (*ProbeResult, error) {
	target, err := s.GetServer(serverID)
	if err != nil {
		return nil, fmt.Errorf("target server not found: %w", err)
	}
	if !target.AuthConfigured() {
		return nil, fmt.Errorf("server %q has no credential configured", target.Name)
	}
	bin := "xray"
	if core == CoreSingBox {
		bin = "sing-box"
	}
	script := "set -e\n" +
		"BIN=$(command -v " + bin + " 2>/dev/null || echo /usr/local/x-ui/bin/" + bin + "-linux-amd64)\n" +
		"[ -x \"$BIN\" ] || BIN=/usr/local/x-ui/bin/" + bin + "\n" +
		"[ -x \"$BIN\" ] || BIN=/usr/local/bin/" + bin + "\n" +
		"if [ -x \"$BIN\" ]; then echo \"XR_BIN=$BIN\"; else echo \"XR_BIN=\"; fi\n" +
		"systemctl list-units 'xrpanel-inbound-*' --no-legend --no-pager 2>/dev/null | awk '{print $1}' || true\n"
	out, runErr := s.Deployer.SSH.Run(ctx, target, script)
	if runErr != nil {
		return nil, fmt.Errorf("pre-deploy probe of %q failed: %w", target.Name, runErr)
	}
	res := &ProbeResult{Core: core}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "XR_BIN="); ok {
			res.BinaryPath = strings.TrimSpace(v)
			continue
		}
		if strings.HasPrefix(line, "xrpanel-inbound-") && strings.HasSuffix(line, ".service") {
			res.StaleUnits = append(res.StaleUnits, line)
		}
	}
	if res.BinaryPath == "" {
		return nil, fmt.Errorf("pre-deploy probe of %q failed: %s binary not found on this server (looked in PATH, /usr/local/x-ui/bin/%s-linux-amd64, /usr/local/x-ui/bin/%s and /usr/local/bin/%s) — install 3x-ui or the standalone core first", target.Name, bin, bin, bin, bin)
	}
	// A unit is stale only if it is active on the target but has no
	// deployed row in the panel DB.
	var rows []XRRemoteInbound
	if err := s.DB.Where("server_id = ? AND status = ?", serverID, StatusDeployed).Find(&rows).Error; err == nil {
		tracked := map[string]bool{}
		for _, r := range rows {
			tracked[fmt.Sprintf("xrpanel-inbound-%d.service", r.InboundId)] = true
		}
		stale := res.StaleUnits[:0]
		for _, u := range res.StaleUnits {
			if !tracked[u] {
				stale = append(stale, u)
			}
		}
		res.StaleUnits = stale
	}
	if len(res.StaleUnits) > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("stale remote units on %q (active but not tracked in the panel): %s — stop them with: systemctl disable --now %s", target.Name, strings.Join(res.StaleUnits, ", "), strings.Join(res.StaleUnits, " ")))
	}
	return res, nil
}

// CleanupStaleRemoteUnits stops and removes every xrpanel-inbound-*
// unit on the target server that has no deployed row in the panel DB,
// plus its /etc/xrpanel/inbounds/<id>.json. Tracked deployed units are
// never touched. Returns the unit names that were removed.
func (s *Service) CleanupStaleRemoteUnits(ctx context.Context, serverID int) ([]string, error) {
	probe, err := s.ProbeTarget(ctx, serverID, CoreXray)
	if err != nil {
		return nil, err
	}
	if len(probe.StaleUnits) == 0 {
		return nil, nil
	}
	target, err := s.GetServer(serverID)
	if err != nil {
		return nil, err
	}
	var sb strings.Builder
	sb.WriteString("set -e\n")
	for _, u := range probe.StaleUnits {
		id := strings.TrimSuffix(strings.TrimPrefix(u, "xrpanel-inbound-"), ".service")
		fmt.Fprintf(&sb, "systemctl disable --now %s 2>/dev/null || true\n", u)
		fmt.Fprintf(&sb, "rm -f /etc/systemd/system/%s /etc/xrpanel/inbounds/%s.json /etc/xrpanel/certs/inbound-%s*.crt /etc/xrpanel/certs/inbound-%s*.key\n", u, id, id, id)
	}
	sb.WriteString("systemctl daemon-reload 2>/dev/null || true\n")
	sb.WriteString("echo XR_STALE_CLEANED\n")
	if _, err := s.Deployer.SSH.Run(ctx, target, sb.String()); err != nil {
		return nil, fmt.Errorf("cleanup of stale units on %q failed: %w", target.Name, err)
	}
	return probe.StaleUnits, nil
}

// remoteInboundAvoidSet merges every port a random preset/inbound port
// must avoid for one target server: local panel inbound ports, the
// target's reserved ports, relay rule ports, SOCKS5 ports and remote
// inbound ports on that target.
func (s *Service) remoteInboundAvoidSet(serverID, excludeInboundID int) map[int]bool {
	avoid := map[int]bool{PanelPort: true}
	var locals []model.Inbound
	if err := s.DB.Model(&model.Inbound{}).Select("port").Find(&locals).Error; err == nil {
		for _, ib := range locals {
			if ib.Id != excludeInboundID {
				avoid[ib.Port] = true
			}
		}
	}
	if serverID > 0 {
		if target, err := s.GetServer(serverID); err == nil {
			for _, p := range ReservedPortsFor(target, DefaultWireGuardPort) {
				avoid[p] = true
			}
			avoid[target.SSHPort] = true
		}
		var rules []XRRelayRule
		if err := s.DB.Find(&rules).Error; err == nil {
			for _, r := range rules {
				if r.RelayID == serverID {
					avoid[r.ListenPort] = true
				}
				if r.LandingID == serverID {
					avoid[r.TargetPort] = true
				}
			}
		}
		var socks []XRSocks5Relay
		if err := s.DB.Find(&socks).Error; err == nil {
			for _, r := range socks {
				if r.RelayID == serverID {
					avoid[r.SocksPort] = true
				}
			}
		}
		var remotes []XRRemoteInbound
		if err := s.DB.Where("server_id = ?", serverID).Find(&remotes).Error; err == nil {
			for _, r := range remotes {
				if r.InboundId == excludeInboundID {
					continue
				}
				var ib model.Inbound
				if err := s.DB.First(&ib, r.InboundId).Error; err == nil {
					avoid[ib.Port] = true
				}
			}
		}
	}
	return avoid
}

// RandomInboundPort picks a free random port (20000-39999) for a new
// inbound on the target server (0 = panel host). It reuses
// PickRandomPort so backend and frontend agree on the range.
func (s *Service) RandomInboundPort(serverID int) (int, error) {
	port := PickRandomPort(s.remoteInboundAvoidSet(serverID, 0))
	if port == 0 {
		return 0, errors.New("no free inbound port in 20000-39999")
	}
	return port, nil
}

// RandomPresetPort draws a random port for one protocol preset on the
// target server, using the same avoid set as RandomInboundPort.
func (s *Service) RandomPresetPort(presetID string, serverID int) (int, error) {
	if _, err := GetPreset(presetID); err != nil {
		return 0, err
	}
	return RandomPortForPreset(presetID, s.remoteInboundAvoidSet(serverID, 0))
}

// DeployRemoteInbound SSH-deploys a stored panel inbound to a target
// XRPanel server as a standalone core unit. The inbound must already
// exist in the panel DB (created by the normal add-inbound flow with
// local runtime skipped). Before deploying it pre-validates (item 3):
// the target's core binary, stale untracked units, and the inbound's
// clients — and fails clearly instead of deploying a unit that
// handshakes but serves nothing. On failure the row is stored as
// failed with the full log and the error is returned — the caller
// must roll the inbound back; there is no silent fallback to the
// panel host.
func (s *Service) DeployRemoteInbound(ctx context.Context, inboundID, serverID int) (*XRRemoteInbound, error) {
	target, err := s.GetServer(serverID)
	if err != nil {
		return nil, fmt.Errorf("target server not found: %w", err)
	}
	if !target.AuthConfigured() {
		return nil, fmt.Errorf("server %q has no credential configured", target.Name)
	}
	var ib model.Inbound
	if err := s.DB.First(&ib, inboundID).Error; err != nil {
		return nil, fmt.Errorf("inbound %d not found: %w", inboundID, err)
	}
	if !ib.Enable {
		return nil, fmt.Errorf("inbound %d is disabled — enable it before deploying", inboundID)
	}
	// A migrated inbound (centralized-Xray) must never be re-deployed
	// remotely: it already runs on the panel host with an egress, and
	// a second live copy on the target would split its traffic. Roll
	// it back first (migrations API) if it should be remote again.
	if existing, err := s.GetRemoteInbound(inboundID); err == nil && existing.Status == StatusMigrated {
		return nil, fmt.Errorf("inbound %d (%q) was migrated to local with an egress — roll it back first (migrations API) if it should run on %q again", inboundID, ib.Remark, target.Name)
	}
	// Item 1: the inbound's port is auto-reserved on the target
	// before the port check runs, so a deployed whole-server binding
	// whose relay IS the target does not reject it (the DNAT now
	// skips the port), and no manual reserved-port step is needed.
	if _, err := s.ReserveInboundPort(serverID, ib.Port); err != nil {
		return nil, err
	}
	if err := s.CheckRemoteInboundPort(serverID, ib.Port, inboundID); err != nil {
		return nil, err
	}
	// Item 3 preflight: core binary present, no stale untracked units
	// blocking the port. The probe runs before any config is written,
	// so a bad target fails here instead of half-deploying.
	core := CoreXray
	if ib.Protocol == model.Hysteria {
		core = CoreSingBox
	}
	probe, err := s.ProbeTarget(ctx, serverID, core)
	if err != nil {
		return nil, err
	}
	// Clients are injected from the panel DB (item a); the build fails
	// hard when the inbound has no clients at all.
	dbClients, err := s.loadInboundClients(inboundID)
	if err != nil {
		return nil, fmt.Errorf("cannot load clients for inbound %d: %w", inboundID, err)
	}
	config, core, certs, err := BuildRemoteInboundConfigWithClients(&ib, dbClients)
	if err != nil {
		return nil, err
	}
	script := remoteInboundDeployScript(&ib, core, config, certs)
	log, runErr := s.Deployer.SSH.Run(ctx, target, script)
	if probe != nil && len(probe.Warnings) > 0 {
		log = strings.Join(probe.Warnings, "\n") + "\n" + log
	}
	row := &XRRemoteInbound{InboundId: inboundID, ServerId: serverID, Core: string(core), Log: truncateLog(log)}
	// Upsert by inbound id so a retry replaces the previous attempt.
	var existing XRRemoteInbound
	if err := s.DB.Where("inbound_id = ?", inboundID).First(&existing).Error; err == nil {
		row.Id = existing.Id
		row.CreatedAt = existing.CreatedAt
	}
	if runErr != nil {
		row.Status = StatusFailed
		_ = s.DB.Save(row).Error
		return row, fmt.Errorf("remote deploy to %q failed: %w", target.Name, runErr)
	}
	row.Status = StatusDeployed
	row.DeployedAt = nowMilli()
	_ = s.DB.Save(row).Error
	return row, nil
}

// CancelRemoteInbound removes the standalone unit/config from the
// target server and deletes the tracking row. A missing row is a
// no-op (nothing was ever deployed there).
func (s *Service) CancelRemoteInbound(ctx context.Context, inboundID int) error {
	var row XRRemoteInbound
	if err := s.DB.Where("inbound_id = ?", inboundID).First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	}
	target, err := s.GetServer(row.ServerId)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			// The server row is gone, so there is nothing to SSH to;
			// drop the tracking row so the inbound can be deleted.
			return s.DB.Delete(&row).Error
		}
		return fmt.Errorf("target server not found: %w", err)
	}
	var ib model.Inbound
	port := 0
	if err := s.DB.First(&ib, inboundID).Error; err == nil {
		port = ib.Port
	}
	log, runErr := s.Deployer.SSH.Run(ctx, target, remoteInboundCancelScript(inboundID, port))
	if runErr != nil {
		row.Status = StatusFailed
		row.Log = truncateLog(log)
		_ = s.DB.Save(&row).Error
		return fmt.Errorf("cancel remote inbound on %q failed: %w", target.Name, runErr)
	}
	return s.DB.Delete(&row).Error
}

// GetRemoteInbound loads one remote-inbound row by inbound id.
func (s *Service) GetRemoteInbound(inboundID int) (*XRRemoteInbound, error) {
	var row XRRemoteInbound
	if err := s.DB.Where("inbound_id = ?", inboundID).First(&row).Error; err != nil {
		return nil, err
	}
	return &row, nil
}

// RemoteInboundDeployed reports whether an inbound currently has a
// deployed remote unit (used to guard edits that would drift the
// remote config).
func (s *Service) RemoteInboundDeployed(inboundID int) (bool, error) {
	row, err := s.GetRemoteInbound(inboundID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, nil
		}
		return false, err
	}
	return row.Status == StatusDeployed, nil
}

// RemoteDeployHasClients reports whether a remote deploy of this inbound
// would pass the no-clients gate in BuildRemoteInboundConfigWithClients.
// Client protocols (vmess/vless/trojan/shadowsocks) need at least one
// client in settings or one enabled panel client; Hysteria and the other
// protocols never block on clients, so they always report true. The
// inbound-creation flow uses this to decide whether to deploy at once or
// leave the row undeployed until the operator adds a client.
func (s *Service) RemoteDeployHasClients(inboundID int) (bool, error) {
	var ib model.Inbound
	if err := s.DB.First(&ib, inboundID).Error; err != nil {
		return false, fmt.Errorf("inbound %d not found: %w", inboundID, err)
	}
	if !clientProtocols[ib.Protocol] {
		return true, nil
	}
	settings, err := decodeJSONMap(ib.Settings, "settings")
	if err != nil {
		return false, err
	}
	if raw, ok := settings["clients"].([]any); ok && len(raw) > 0 {
		return true, nil
	}
	dbClients, err := s.loadInboundClients(inboundID)
	if err != nil {
		return false, fmt.Errorf("cannot load clients for inbound %d: %w", inboundID, err)
	}
	return len(dbClients) > 0, nil
}

// RecordRemoteInboundStatus upserts the tracking row for a remote inbound
// with the given status (pending/failed/deployed) and log. Creation uses
// it to remember an undeployed target (pending) or a failed deploy
// attempt (failed) so the inbound list can offer a retry; a later
// DeployRemoteInbound overwrites the row with the real outcome.
func (s *Service) RecordRemoteInboundStatus(inboundID, serverID int, status, log string) error {
	core := CoreXray
	var ib model.Inbound
	if err := s.DB.First(&ib, inboundID).Error; err == nil && ib.Protocol == model.Hysteria {
		core = CoreSingBox
	}
	row := &XRRemoteInbound{InboundId: inboundID, ServerId: serverID, Core: string(core), Status: status, Log: truncateLog(log)}
	var existing XRRemoteInbound
	if err := s.DB.Where("inbound_id = ?", inboundID).First(&existing).Error; err == nil {
		row.Id = existing.Id
		row.CreatedAt = existing.CreatedAt
	}
	return s.DB.Save(row).Error
}

// ListRemoteInbounds returns all remote-inbound rows.
func (s *Service) ListRemoteInbounds() ([]XRRemoteInbound, error) {
	var rows []XRRemoteInbound
	if err := s.DB.Order("id asc").Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}
