package xrpanel

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Pinned tool versions. gost v2 is in maintenance mode (superseded by
// go-gost/gost v3) but v2.11.5 is the last widely-used v2 line and its
// -L tcp://:port/target:port syntax is what the unit files below use.
// realm 2.6.3 ships realm-x86_64-unknown-linux-gnu.tar.gz.
const (
	gostVersion  = "2.11.5"
	realmVersion = "2.6.3"
)

// Deployer runs relay deployments over SSH. It holds no database handle:
// methods take the loaded rows, mutate the binding/rule in memory (keys,
// status is set by the service layer), and return the combined remote log.
type Deployer struct {
	SSH SSHRunner
}

// NewDeployer builds a Deployer on the system OpenSSH runner.
func NewDeployer() *Deployer {
	return &Deployer{SSH: SystemSSHRunner{}}
}

// generateWGKeypair creates a WireGuard (X25519) keypair in wg's base64
// format. Keys are generated on the panel so both ends' configs can be
// written in a single SSH call each — no extra round trips, and the keys
// persist in the DB (private halves encrypted) for redeploy.
func generateWGKeypair() (priv, pub string, err error) {
	curve := ecdh.X25519()
	key, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	priv = base64.StdEncoding.EncodeToString(key.Bytes())
	pub = base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	return priv, pub, nil
}

// ensureBindingKeys generates and stores (encrypted) WireGuard keypairs on
// the binding when it has none yet, and returns the plaintext halves the
// deploy scripts need.
func ensureBindingKeys(b *XRRelayBinding) (relayPriv, relayPub, landingPriv, landingPub string, err error) {
	if b.RelayPublicKey != "" {
		if relayPriv, err = DecryptSecret(b.RelayPrivateKeyEncrypted); err != nil {
			return "", "", "", "", err
		}
		relayPub = b.RelayPublicKey
	} else {
		relayPriv, relayPub, err = generateWGKeypair()
		if err != nil {
			return "", "", "", "", err
		}
		enc, err := EncryptSecret(relayPriv)
		if err != nil {
			return "", "", "", "", err
		}
		b.RelayPrivateKeyEncrypted = enc
		b.RelayPublicKey = relayPub
	}
	if b.LandingPublicKey != "" {
		if landingPriv, err = DecryptSecret(b.LandingPrivateKeyEncrypted); err != nil {
			return "", "", "", "", err
		}
		landingPub = b.LandingPublicKey
	} else {
		landingPriv, landingPub, err = generateWGKeypair()
		if err != nil {
			return "", "", "", "", err
		}
		enc, err := EncryptSecret(landingPriv)
		if err != nil {
			return "", "", "", "", err
		}
		b.LandingPrivateKeyEncrypted = enc
		b.LandingPublicKey = landingPub
	}
	return relayPriv, relayPub, landingPriv, landingPub, nil
}

const installWireGuardSnippet = `
export DEBIAN_FRONTEND=noninteractive
command -v wg >/dev/null 2>&1 || command -v wg-quick >/dev/null 2>&1 || {
  (apt-get update -qq && apt-get install -y -qq wireguard iptables iproute2 curl) ||
  (yum install -y -q wireguard-tools iptables iproute curl) ||
  (apk add --no-cache wireguard-tools iptables iproute2 curl) ||
  (dnf install -y -q wireguard-tools iptables iproute curl);
}
command -v wg >/dev/null 2>&1 || { echo "ERROR: wireguard install failed (no apt/yum/dnf/apk path worked)"; exit 1; }
`

// reservedPostUp renders the relay's PostUp/PostDown iptables lines: a
// dedicated nat chain XR-RELAY that RETURNs reserved ports untouched and
// DNATs everything else to this binding's landing tunnel IP. Every
// command carries `|| true` — wg-quick runs PostUp under `set -e`, so
// one failing rule must not abort the whole bring-up (this was the real
// cause of the earlier landing deploy failure).
//
// The chain name XR-RELAY is still shared per relay server: whole
// mode owns it, and at most one whole-mode binding may be deployed at
// a time (enforced by the service), so the chain belongs to exactly
// that binding. Tunnel mode never builds it.
func reservedPostUp(reserved []int, action string, tp TunnelParams) string {
	// action is "-A" (PostUp) or "-D" (PostDown).
	var sb strings.Builder
	chain := func(args ...string) {
		fmt.Fprintf(&sb, "iptables -t nat %s XR-RELAY %s || true\n", action, strings.Join(args, " "))
	}
	if action == "-A" {
		sb.WriteString("iptables -t nat -N XR-RELAY 2>/dev/null || true\n")
	}
	for _, p := range reserved {
		chain("-p", "tcp", "--dport", fmt.Sprint(p), "-j", "RETURN")
		chain("-p", "udp", "--dport", fmt.Sprint(p), "-j", "RETURN")
	}
	chain("-p", "tcp", "-j", "DNAT", "--to-destination", tp.LandingIP)
	chain("-p", "udp", "-j", "DNAT", "--to-destination", tp.LandingIP)
	if action == "-A" {
		sb.WriteString("iptables -t nat -C PREROUTING -j XR-RELAY 2>/dev/null || iptables -t nat -A PREROUTING -j XR-RELAY || true\n")
		sb.WriteString("iptables -t nat -C POSTROUTING -o " + tp.Interface + " -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -o " + tp.Interface + " -j MASQUERADE || true\n")
		sb.WriteString("iptables -C FORWARD -i " + tp.Interface + " -j ACCEPT 2>/dev/null || iptables -A FORWARD -i " + tp.Interface + " -j ACCEPT || true\n")
		sb.WriteString("iptables -C FORWARD -o " + tp.Interface + " -j ACCEPT 2>/dev/null || iptables -A FORWARD -o " + tp.Interface + " -j ACCEPT || true\n")
	} else {
		sb.WriteString("iptables -t nat -D PREROUTING -j XR-RELAY 2>/dev/null || true\n")
		sb.WriteString("iptables -t nat -D POSTROUTING -o " + tp.Interface + " -j MASQUERADE 2>/dev/null || true\n")
		sb.WriteString("iptables -D FORWARD -i " + tp.Interface + " -j ACCEPT 2>/dev/null || true\n")
		sb.WriteString("iptables -D FORWARD -o " + tp.Interface + " -j ACCEPT 2>/dev/null || true\n")
		sb.WriteString("iptables -t nat -F XR-RELAY 2>/dev/null || true\n")
		sb.WriteString("iptables -t nat -X XR-RELAY 2>/dev/null || true\n")
	}
	return sb.String()
}

// wgPersistSnippet renders the boot-persistence half of a tunnel
// deploy: enable wg-quick@<interface> so systemd brings the tunnel
// back after a reboot. The config file the deploy just wrote is
// exactly what the unit reads, so the interface comes up with the
// same keys, addresses and PostUp/PostDown rules — including the
// whole-mode DNAT chain, MASQUERADE and table-200 rules, which all
// live in the config as PostUp/PostDown and are replayed by
// wg-quick at boot.
//
// Enable is idempotent (running it twice is a no-op), and the block
// never fails the script: on a host without systemd (or without the
// wg-quick@ template unit) it prints a WARN line into the deploy log
// instead of aborting — the tunnel itself is already up, only the
// reboot survival is missing, and the operator can see that in the
// log.
func wgPersistSnippet(tp TunnelParams) string {
	return "if systemctl enable wg-quick@" + tp.Interface + " 2>/dev/null; then echo WG_PERSIST_ENABLED; else echo \"WARN: could not enable wg-quick@" + tp.Interface + " — the tunnel is up now but will not survive a reboot\"; fi\n"
}

// persistSysctlSnippet pins sysctls that the deploy sets at runtime
// (sysctl -w) into /etc/sysctl.d/99-xrpanel.conf, so a reboot keeps
// them: systemd-sysctl applies the file at boot. Same grep+sed-or-
// append shape as the BBR script in server_setup.go. Every line is
// guarded so a read-only /etc or a missing sysctl binary never
// aborts the deploy. The file is shared by all bindings on the host
// (one line per key), so cancel never removes it — ip_forward=1 and
// src_valid_mark=1 are benign on their own.
func persistSysctlSnippet(pairs ...string) string {
	var sb strings.Builder
	sb.WriteString("mkdir -p /etc/sysctl.d 2>/dev/null || true\n")
	for _, kv := range pairs {
		key := strings.SplitN(kv, "=", 2)[0]
		fmt.Fprintf(&sb, "grep -q '^%s' /etc/sysctl.d/99-xrpanel.conf 2>/dev/null && sed -i 's/^%s.*/%s/' /etc/sysctl.d/99-xrpanel.conf 2>/dev/null || echo '%s' >> /etc/sysctl.d/99-xrpanel.conf 2>/dev/null || true\n", key, key, kv, kv)
	}
	sb.WriteString("sysctl -p /etc/sysctl.d/99-xrpanel.conf 2>/dev/null || true\n")
	return sb.String()
}

// relayWGScript builds the relay-side deploy script (step 1). It is
// idempotent: this binding's old interface, chain and jump rule are
// removed before the new config is written, and WireGuard is not
// reinstalled when present.
//
// mode selects the shape (see XRRelayBinding.Mode): "whole" is the
// original DNAT relay (PostUp carries the XR-RELAY chain, MASQUERADE
// and FORWARD rules); "tunnel" is a pure tunnel — no DNAT, no
// MASQUERADE, no FORWARD rules, and the script verifies the result
// and prints markers the service checks (TUNNEL_DNAT_ABSENT,
// TUNNEL_MASQ_ABSENT, TUNNEL_WG_OK) so a mode switch that silently
// leaves a DNAT rule behind is caught and reported instead of
// silently stealing the relay's own inbound ports.
//
// tp is this binding's tunnel identity (interface + IPs): every
// binding deploys its own interface and config file, so deploying one
// binding can never overwrite another's.
//
// removeChain matters only in tunnel mode: a fresh tunnel deploy
// must NOT touch the shared XR-RELAY chain (it may belong to the one
// deployed whole-mode binding), while a whole->tunnel switch must
// remove this binding's own chain — the service passes true only for
// that switch. The TUNNEL_DNAT_ABSENT check is scoped the same way:
// with removeChain it requires no XR-RELAY reference in PREROUTING
// at all; without it, it only fails when the chain still DNATs to
// THIS binding's landing IP (another binding's chain DNATs
// elsewhere and must be left alone).
func relayWGScript(b *XRRelayBinding, relayPriv, landingPub string, reserved []int, mode string, tp TunnelParams, removeChain bool) string {
	tunnel := mode == BindingModeTunnel
	wgPort := b.WGPort
	if wgPort == 0 {
		wgPort = DefaultWireGuardPort
	}
	var sb strings.Builder
	sb.WriteString("set -e\n")
	sb.WriteString(installWireGuardSnippet)
	sb.WriteString("sysctl -w net.ipv4.ip_forward=1 || true\n")
	sb.WriteString("sysctl -w net.ipv4.conf.all.src_valid_mark=1 || true\n")
	// The -w values above are lost on reboot; pin them so a rebooted
	// relay still forwards (whole mode needs both).
	sb.WriteString(persistSysctlSnippet("net.ipv4.ip_forward=1", "net.ipv4.conf.all.src_valid_mark=1"))
	sb.WriteString("wg-quick down " + tp.Interface + " 2>/dev/null || true\n")
	sb.WriteString("ip link del " + tp.Interface + " 2>/dev/null || true\n")
	if !tunnel || removeChain {
		sb.WriteString("iptables -t nat -D PREROUTING -j XR-RELAY 2>/dev/null || true\n")
		sb.WriteString("iptables -t nat -F XR-RELAY 2>/dev/null || true\n")
		sb.WriteString("iptables -t nat -X XR-RELAY 2>/dev/null || true\n")
	}
	if tunnel {
		// Tunnel mode: only this binding's own per-interface rules
		// may be stale (a previous whole-mode incarnation of this
		// binding leaves MASQUERADE/FORWARD on its interface when
		// its config was lost). Never touch another binding's
		// rules — they live on other interfaces.
		sb.WriteString("iptables -t nat -D POSTROUTING -o " + tp.Interface + " -j MASQUERADE 2>/dev/null || true\n")
		sb.WriteString("iptables -D FORWARD -i " + tp.Interface + " -j ACCEPT 2>/dev/null || true\n")
		sb.WriteString("iptables -D FORWARD -o " + tp.Interface + " -j ACCEPT 2>/dev/null || true\n")
	}
	sb.WriteString("mkdir -p /etc/wireguard\n")
	sb.WriteString("cat > /etc/wireguard/" + tp.Interface + ".conf <<'EOF'\n")
	sb.WriteString("[Interface]\n")
	fmt.Fprintf(&sb, "PrivateKey = %s\n", relayPriv)
	fmt.Fprintf(&sb, "Address = %s/32\n", tp.RelayIP)
	fmt.Fprintf(&sb, "ListenPort = %d\n", wgPort)
	if !tunnel {
		for _, line := range strings.Split(strings.TrimRight(reservedPostUp(reserved, "-A", tp), "\n"), "\n") {
			fmt.Fprintf(&sb, "PostUp = %s\n", line)
		}
		for _, line := range strings.Split(strings.TrimRight(reservedPostUp(reserved, "-D", tp), "\n"), "\n") {
			fmt.Fprintf(&sb, "PostDown = %s\n", line)
		}
	}
	sb.WriteString("\n[Peer]\n")
	fmt.Fprintf(&sb, "PublicKey = %s\n", landingPub)
	fmt.Fprintf(&sb, "AllowedIPs = %s/32\n", tp.LandingIP)
	sb.WriteString("EOF\n")
	sb.WriteString("chmod 600 /etc/wireguard/" + tp.Interface + ".conf\n")
	sb.WriteString("wg-quick up " + tp.Interface + "\n")
	sb.WriteString("wg show " + tp.Interface + "\n")
	// Boot persistence: enable wg-quick@ for this binding's own
	// interface, so a reboot brings the tunnel (and its PostUp
	// rules) back without anyone clicking deploy again.
	sb.WriteString(wgPersistSnippet(tp))
	if tunnel {
		// Tunnel mode must be verified, not assumed: a leftover DNAT
		// rule would silently steal the relay's own inbound ports.
		// Each check prints a marker the service requires, and aborts
		// loudly (exit 1) if the rule is still there. The handshake
		// wait mirrors the landing script (up to ~10s).
		if removeChain {
			sb.WriteString("if iptables -t nat -S PREROUTING 2>/dev/null | grep -q \"XR-RELAY\"; then echo \"ERROR: XR-RELAY chain still referenced in PREROUTING after tunnel-mode switch\"; exit 1; fi\n")
		} else {
			// Only this binding's own DNAT is a problem: the
			// XR-RELAY chain carries RETURN rules (no IP) plus one
			// DNAT per whole-mode binding, so grepping for this
			// binding's landing IP matches exactly its own DNAT.
			// Another binding's chain DNATs elsewhere and must be
			// left alone.
			sb.WriteString("if iptables -t nat -S XR-RELAY 2>/dev/null | grep -q \"" + tp.LandingIP + "\"; then echo \"ERROR: XR-RELAY chain still DNATs to this binding's landing " + tp.LandingIP + " — cancel the whole-server binding first\"; exit 1; fi\n")
		}
		sb.WriteString("echo TUNNEL_DNAT_ABSENT\n")
		sb.WriteString("if iptables -t nat -S POSTROUTING 2>/dev/null | grep -q \"" + tp.Interface + " -j MASQUERADE\"; then echo \"ERROR: MASQUERADE rule still present on POSTROUTING after tunnel-mode switch\"; exit 1; fi\n")
		sb.WriteString("echo TUNNEL_MASQ_ABSENT\n")
		sb.WriteString("for i in 1 2 3 4 5; do sleep 2; if wg show " + tp.Interface + " latest-handshakes | grep -qv ' 0$'; then break; fi; done\n")
		sb.WriteString("if wg show " + tp.Interface + " latest-handshakes | grep -qv ' 0$'; then echo TUNNEL_WG_OK; else echo \"ERROR: no WireGuard handshake from the landing after tunnel-mode switch\"; exit 1; fi\n")
	}
	sb.WriteString("echo RELAY_WG_UP\n")
	return sb.String()
}

// landingWGScript builds the landing-side deploy script (step 2). The
// landing NEVER changes its default route: it only adds return policy
// routing (table 200 + connmark) so replies to tunnel traffic go back
// through the relay. Pre-cleanup deletes any stale tun0/table-200 rules,
// routes and iptables residuals before adding new ones.
//
// Cleanup is scoped to this binding: its own `from <landingIP>` rule,
// its own default-via route (targeted delete, never `ip route flush
// table 200` — that would wipe another binding's routes on this
// landing) and its interface-scoped mangle rules. The fwmark rule and
// the OUTPUT restore-mark are shared with other bindings on this
// landing, so only whole mode — which owns them — touches those.
// tp is this binding's tunnel identity.
func landingWGScript(b *XRRelayBinding, relay *XRServer, landingPriv, relayPub string, mode string, tp TunnelParams) string {
	tunnel := mode == BindingModeTunnel
	wgPort := b.WGPort
	if wgPort == 0 {
		wgPort = DefaultWireGuardPort
	}
	var sb strings.Builder
	sb.WriteString("set -e\n")
	sb.WriteString(installWireGuardSnippet)
	sb.WriteString("wg-quick down " + tp.Interface + " 2>/dev/null || true\n")
	sb.WriteString("ip link del " + tp.Interface + " 2>/dev/null || true\n")
	sb.WriteString("ip rule del from " + tp.LandingIP + " table 200 priority 200 2>/dev/null || true\n")
	if !tunnel {
		sb.WriteString("ip rule del fwmark 200 table 200 priority 201 2>/dev/null || true\n")
	}
	sb.WriteString("ip route del default via " + tp.RelayIP + " dev " + tp.Interface + " table 200 2>/dev/null || true\n")
	sb.WriteString("iptables -t mangle -D PREROUTING -i " + tp.Interface + " -j CONNMARK --set-mark 200 2>/dev/null || true\n")
	if !tunnel {
		sb.WriteString("iptables -t mangle -D OUTPUT -j CONNMARK --restore-mark 2>/dev/null || true\n")
	}
	sb.WriteString("mkdir -p /etc/wireguard\n")
	sb.WriteString("cat > /etc/wireguard/" + tp.Interface + ".conf <<'EOF'\n")
	sb.WriteString("[Interface]\n")
	fmt.Fprintf(&sb, "PrivateKey = %s\n", landingPriv)
	fmt.Fprintf(&sb, "Address = %s/32\n", tp.LandingIP)
	// Every PostUp/PostDown command carries `|| true` (see reservedPostUp).
	// In tunnel mode the landing's default route is NOT redirected:
	// PostUp adds no table-200 rules, so the landing keeps its own
	// public gateway (its exit IP stays its own) while the tunnel
	// itself still works for the panel host's egress traffic. The
	// pre-cleanup above already removed any table-200 rules from a
	// whole-mode install, and PostDown keeps removing them.
	if !tunnel {
		sb.WriteString("PostUp = ip rule del from " + tp.LandingIP + " table 200 priority 200 2>/dev/null || true\n")
		sb.WriteString("PostUp = ip rule add from " + tp.LandingIP + " table 200 priority 200 || true\n")
		sb.WriteString("PostUp = ip route del default via " + tp.RelayIP + " dev " + tp.Interface + " table 200 2>/dev/null || true\n")
		sb.WriteString("PostUp = ip route add default via " + tp.RelayIP + " dev " + tp.Interface + " table 200 || true\n")
		sb.WriteString("PostUp = iptables -t mangle -C PREROUTING -i " + tp.Interface + " -j CONNMARK --set-mark 200 2>/dev/null || iptables -t mangle -A PREROUTING -i " + tp.Interface + " -j CONNMARK --set-mark 200 || true\n")
		sb.WriteString("PostUp = iptables -t mangle -C OUTPUT -j CONNMARK --restore-mark 2>/dev/null || iptables -t mangle -A OUTPUT -j CONNMARK --restore-mark || true\n")
		sb.WriteString("PostUp = ip rule del fwmark 200 table 200 priority 201 2>/dev/null || true\n")
		sb.WriteString("PostUp = ip rule add fwmark 200 table 200 priority 201 || true\n")
	}
	sb.WriteString("PostDown = ip rule del from " + tp.LandingIP + " table 200 priority 200 2>/dev/null || true\n")
	if !tunnel {
		sb.WriteString("PostDown = ip rule del fwmark 200 table 200 priority 201 2>/dev/null || true\n")
	}
	sb.WriteString("PostDown = ip route del default via " + tp.RelayIP + " dev " + tp.Interface + " table 200 2>/dev/null || true\n")
	sb.WriteString("PostDown = iptables -t mangle -D PREROUTING -i " + tp.Interface + " -j CONNMARK --set-mark 200 2>/dev/null || true\n")
	if !tunnel {
		sb.WriteString("PostDown = iptables -t mangle -D OUTPUT -j CONNMARK --restore-mark 2>/dev/null || true\n")
	}
	sb.WriteString("\n[Peer]\n")
	fmt.Fprintf(&sb, "PublicKey = %s\n", relayPub)
	fmt.Fprintf(&sb, "Endpoint = %s:%d\n", relay.Address, wgPort)
	fmt.Fprintf(&sb, "AllowedIPs = %s/32\n", tp.RelayIP)
	sb.WriteString("PersistentKeepalive = 25\n")
	sb.WriteString("EOF\n")
	sb.WriteString("chmod 600 /etc/wireguard/" + tp.Interface + ".conf\n")
	sb.WriteString("wg-quick up " + tp.Interface + "\n")
	// Wait for the first handshake (up to ~10s) — a config that is up
	// but never handshakes is not a working tunnel.
	sb.WriteString("for i in 1 2 3 4 5; do sleep 2; if wg show " + tp.Interface + " latest-handshakes | grep -qv ' 0$'; then break; fi; done\n")
	sb.WriteString("wg show " + tp.Interface + "\n")
	// Boot persistence: enable wg-quick@ for this binding's own
	// interface, so a reboot brings the tunnel (and its whole-mode
	// PostUp table-200 rules) back without anyone clicking deploy
	// again. The landing sets no sysctls at runtime, so there is
	// nothing else to pin here.
	sb.WriteString(wgPersistSnippet(tp))
	if tunnel {
		// Verify THIS binding's default route was restored to the
		// landing's own public gateway: no table-200 rule for this
		// binding's landing IP may survive the switch. The check is
		// scoped to this binding's address on purpose — another
		// binding's table-200 rules on this landing are its own
		// business and must not fail this deploy. The marker is
		// required by the service; a leftover rule aborts the switch
		// loudly instead of silently keeping the old whole-server exit.
		sb.WriteString("if ip rule show 2>/dev/null | grep -q \"from " + tp.LandingIP + " lookup 200\"; then echo \"ERROR: table 200 policy routing for this tunnel (" + tp.LandingIP + ") still present after tunnel-mode switch\"; exit 1; fi\n")
		sb.WriteString("echo TUNNEL_ROUTE_RESTORED\n")
	}
	sb.WriteString("echo LANDING_WG_UP\n")
	return sb.String()
}

// DeployBinding deploys a whole-server binding in two steps — relay first,
// then landing — so each SSH call stays short (the panel's request budget
// is 30s; a single combined call used to time out). Keys are generated on
// the panel when the binding has none. tp is this binding's tunnel
// identity; reserved is the relay's DNAT skip list (already including
// the WireGuard ports of the other deployed bindings on the relay);
// removeChain lets a whole->tunnel switch remove the shared XR-RELAY
// chain (see relayWGScript). Returns the combined log.
func (d *Deployer) DeployBinding(ctx context.Context, b *XRRelayBinding, relay, landing *XRServer, reserved []int, tp TunnelParams, removeChain bool) (string, error) {
	relayPriv, relayPub, landingPriv, landingPub, err := ensureBindingKeys(b)
	if err != nil {
		return "", err
	}

	relayScript := relayWGScript(b, relayPriv, landingPub, reserved, b.EffectiveMode(), tp, removeChain)
	out1, err := d.SSH.Run(ctx, relay, relayScript)
	log := "=== step 1: relay " + relay.Address + " ===\n" + out1
	if err != nil {
		return log, err
	}
	if b.EffectiveMode() == BindingModeTunnel && !strings.Contains(out1, "TUNNEL_DNAT_ABSENT") {
		return log, errors.New("tunnel-mode relay deploy did not report TUNNEL_DNAT_ABSENT — the DNAT chain may still be present; the binding was NOT switched")
	}
	if b.EffectiveMode() == BindingModeTunnel && !strings.Contains(out1, "TUNNEL_MASQ_ABSENT") {
		return log, errors.New("tunnel-mode relay deploy did not report TUNNEL_MASQ_ABSENT — the MASQUERADE rule may still be present; the binding was NOT switched")
	}
	if b.EffectiveMode() == BindingModeTunnel && !strings.Contains(out1, "TUNNEL_WG_OK") {
		return log, errors.New("tunnel-mode relay deploy did not report TUNNEL_WG_OK — no WireGuard handshake from the landing; the binding was NOT switched")
	}
	landingScript := landingWGScript(b, relay, landingPriv, relayPub, b.EffectiveMode(), tp)
	out2, err := d.SSH.Run(ctx, landing, landingScript)
	log += "\n=== step 2: landing " + landing.Address + " ===\n" + out2
	if err != nil {
		return log, err
	}
	if b.EffectiveMode() == BindingModeTunnel && !strings.Contains(out2, "TUNNEL_ROUTE_RESTORED") {
		return log, errors.New("tunnel-mode landing deploy did not report TUNNEL_ROUTE_RESTORED — table-200 policy routing may still be present; the binding was NOT switched")
	}
	return log, nil
}

// CancelBinding tears a whole-server binding down. Landing FIRST: its
// policy routing is removed so its default exit is restored before the
// relay stops forwarding — otherwise return traffic would blackhole.
// Then the relay's DNAT chain and tunnel are removed.
//
// Cleanup is scoped to this binding's own interface, addresses and
// rules. In tunnel mode the shared XR-RELAY chain, the fwmark rule and
// the OUTPUT restore-mark are left alone — they may belong to the one
// deployed whole-mode binding. In whole mode this binding owns them
// (at most one whole-mode binding may be deployed), so they are
// removed here.
// cancelBindingLandingScript renders the landing half of a binding
// cancel: tunnel down, persistence disabled (so a reboot cannot
// resurrect the cancelled tunnel), policy routing removed, config
// deleted. In tunnel mode the shared fwmark rule and the OUTPUT
// restore-mark are left alone — they may belong to the one deployed
// whole-mode binding.
func cancelBindingLandingScript(b *XRRelayBinding, tp TunnelParams) string {
	whole := b.EffectiveMode() == BindingModeWhole
	var sb strings.Builder
	sb.WriteString("set -e\n")
	fmt.Fprintf(&sb, "wg-quick down %s 2>/dev/null || true\n", tp.Interface)
	fmt.Fprintf(&sb, "ip link del %s 2>/dev/null || true\n", tp.Interface)
	fmt.Fprintf(&sb, "systemctl disable wg-quick@%s 2>/dev/null || true\n", tp.Interface)
	fmt.Fprintf(&sb, "ip rule del from %s table 200 priority 200 2>/dev/null || true\n", tp.LandingIP)
	if whole {
		sb.WriteString("ip rule del fwmark 200 table 200 priority 201 2>/dev/null || true\n")
	}
	fmt.Fprintf(&sb, "ip route del default via %s dev %s table 200 2>/dev/null || true\n", tp.RelayIP, tp.Interface)
	fmt.Fprintf(&sb, "iptables -t mangle -D PREROUTING -i %s -j CONNMARK --set-mark 200 2>/dev/null || true\n", tp.Interface)
	if whole {
		sb.WriteString("iptables -t mangle -D OUTPUT -j CONNMARK --restore-mark 2>/dev/null || true\n")
	}
	fmt.Fprintf(&sb, "rm -f /etc/wireguard/%s.conf\n", tp.Interface)
	sb.WriteString("echo LANDING_TUNNEL_REMOVED\n")
	return sb.String()
}

// cancelBindingRelayScript renders the relay half of a binding
// cancel: tunnel down, persistence disabled, DNAT chain removed in
// whole mode only, per-interface rules removed, config deleted.
func cancelBindingRelayScript(b *XRRelayBinding, tp TunnelParams) string {
	whole := b.EffectiveMode() == BindingModeWhole
	var sb strings.Builder
	sb.WriteString("set -e\n")
	fmt.Fprintf(&sb, "wg-quick down %s 2>/dev/null || true\n", tp.Interface)
	fmt.Fprintf(&sb, "ip link del %s 2>/dev/null || true\n", tp.Interface)
	fmt.Fprintf(&sb, "systemctl disable wg-quick@%s 2>/dev/null || true\n", tp.Interface)
	if whole {
		sb.WriteString("iptables -t nat -D PREROUTING -j XR-RELAY 2>/dev/null || true\n")
		sb.WriteString("iptables -t nat -F XR-RELAY 2>/dev/null || true\n")
		sb.WriteString("iptables -t nat -X XR-RELAY 2>/dev/null || true\n")
	}
	fmt.Fprintf(&sb, "iptables -t nat -D POSTROUTING -o %s -j MASQUERADE 2>/dev/null || true\n", tp.Interface)
	fmt.Fprintf(&sb, "iptables -D FORWARD -i %s -j ACCEPT 2>/dev/null || true\n", tp.Interface)
	fmt.Fprintf(&sb, "iptables -D FORWARD -o %s -j ACCEPT 2>/dev/null || true\n", tp.Interface)
	fmt.Fprintf(&sb, "rm -f /etc/wireguard/%s.conf\n", tp.Interface)
	sb.WriteString("echo RELAY_TUNNEL_REMOVED\n")
	return sb.String()
}

func (d *Deployer) CancelBinding(ctx context.Context, b *XRRelayBinding, relay, landing *XRServer) (string, error) {
	tp, err := b.TunnelParams()
	if err != nil {
		return "", err
	}
	out1, err := d.SSH.Run(ctx, landing, cancelBindingLandingScript(b, tp))
	log := "=== cancel step 1: landing " + landing.Address + " (exit restored) ===\n" + out1
	if err != nil {
		return log, err
	}
	out2, err := d.SSH.Run(ctx, relay, cancelBindingRelayScript(b, tp))
	log += "\n=== cancel step 2: relay " + relay.Address + " (forwarding cleared) ===\n" + out2
	if err != nil {
		return log, err
	}
	return log, nil
}

const installToolSnippet = `
install_gost() {
  command -v gost >/dev/null 2>&1 && return 0
  arch=$(uname -m); case "$arch" in x86_64) arch=amd64;; aarch64) arch=arm64;; *) echo "ERROR: unsupported arch $arch for gost"; return 1;; esac
  tmp=$(mktemp -d)
  curl -fsSL -o "$tmp/gost.gz" "https://github.com/ginuerzh/gost/releases/download/v` + gostVersion + `/gost-linux-${arch}-` + gostVersion + `.gz" || wget -q -O "$tmp/gost.gz" "https://github.com/ginuerzh/gost/releases/download/v` + gostVersion + `/gost-linux-${arch}-` + gostVersion + `.gz" || { echo "ERROR: gost download failed"; return 1; }
  gzip -dc "$tmp/gost.gz" > /usr/local/bin/gost && chmod +x /usr/local/bin/gost && rm -rf "$tmp"
}
install_realm() {
  command -v realm >/dev/null 2>&1 && return 0
  arch=$(uname -m); case "$arch" in x86_64) triple=x86_64-unknown-linux-gnu;; aarch64) triple=aarch64-unknown-linux-gnu;; *) echo "ERROR: unsupported arch $arch for realm"; return 1;; esac
  tmp=$(mktemp -d)
  curl -fsSL -o "$tmp/realm.tar.gz" "https://github.com/zhboner/realm/releases/download/v` + realmVersion + `/realm-${triple}.tar.gz" || wget -q -O "$tmp/realm.tar.gz" "https://github.com/zhboner/realm/releases/download/v` + realmVersion + `/realm-${triple}.tar.gz" || { echo "ERROR: realm download failed"; return 1; }
  tar -xzf "$tmp/realm.tar.gz" -C /usr/local/bin realm && chmod +x /usr/local/bin/realm && rm -rf "$tmp"
}
install_socat() {
  command -v socat >/dev/null 2>&1 && return 0
  (apt-get update -qq && apt-get install -y -qq socat) || (yum install -y -q socat) || (apk add --no-cache socat) || (dnf install -y -q socat)
}
`

// ruleExecStart renders the systemd ExecStart for a single-port rule.
// gost/realm/socat handle the UDP half; iptables DNAT (added alongside)
// is the kernel fast path for TCP. tool=iptables uses DNAT for both.
func ruleExecStart(rule *XRRelayRule, landing *XRServer) (string, error) {
	target := fmt.Sprintf("%s:%d", landing.Address, rule.TargetPort)
	switch rule.Tool {
	case "gost":
		parts := []string{}
		if strings.Contains(rule.Protocol, "tcp") {
			parts = append(parts, fmt.Sprintf("-L tcp://:%d/%s", rule.ListenPort, target))
		}
		if strings.Contains(rule.Protocol, "udp") {
			parts = append(parts, fmt.Sprintf("-L udp://:%d/%s", rule.ListenPort, target))
		}
		return "/usr/local/bin/gost " + strings.Join(parts, " "), nil
	case "realm":
		return "/usr/local/bin/realm -c /etc/realm/rule-" + fmt.Sprint(rule.Id) + ".toml", nil
	case "socat":
		return "/usr/local/bin/xrpanel-socat-" + fmt.Sprint(rule.Id) + ".sh", nil
	case "iptables":
		return "", nil // no userspace process; DNAT only
	default:
		return "", fmt.Errorf("unknown relay tool %q (want gost/realm/socat/iptables)", rule.Tool)
	}
}

func ruleInstallCall(rule *XRRelayRule) string {
	switch rule.Tool {
	case "gost":
		return "install_gost"
	case "realm":
		return "install_realm"
	case "socat":
		return "install_socat"
	default:
		return "true"
	}
}

// keepSNATContains reports whether proto is in the keep list passed
// to cancelRuleScript (protocols whose SNAT line another deployed
// rule still shares).
func keepSNATContains(keep []string, proto string) bool {
	for _, p := range keep {
		if p == proto {
			return true
		}
	}
	return false
}

// ruleDNATProtos lists the protocols the DNAT fast path covers: TCP for
// every tool, UDP too when the tool is iptables itself (no userspace
// process exists then). The SNAT lines cover exactly the same set.
func ruleDNATProtos(rule *XRRelayRule) []string {
	protos := []string{"tcp"}
	if rule.Tool == "iptables" && strings.Contains(rule.Protocol, "udp") {
		protos = append(protos, "udp")
	}
	return protos
}

// ruleDNATLines renders the idempotent iptables DNAT rules for one
// single-port rule: each line checks first (-C) so re-running it never
// creates a duplicate rule.
func ruleDNATLines(rule *XRRelayRule, landing *XRServer) string {
	var sb strings.Builder
	for _, proto := range ruleDNATProtos(rule) {
		fmt.Fprintf(&sb, "iptables -t nat -C PREROUTING -p %s --dport %d -j DNAT --to-destination %s:%d 2>/dev/null || iptables -t nat -A PREROUTING -p %s --dport %d -j DNAT --to-destination %s:%d || true\n",
			proto, rule.ListenPort, landing.Address, rule.TargetPort, proto, rule.ListenPort, landing.Address, rule.TargetPort)
	}
	return sb.String()
}

// ruleSNATLines renders the idempotent iptables MASQUERADE rules for
// one single-port rule: the reply half of the DNAT fast path. DNAT
// alone rewrites the destination to the landing's public IP, so in
// tunnel mode the landing answers the client directly and the client
// drops the reply (wrong source address) — the connection opens but
// never receives a banner. MASQUERADE rewrites the source to the
// relay, so replies come back through the relay and conntrack undoes
// both rewrites. Same protocol set as the DNAT lines.
//
// Two safety notes, verified from code, not assumed:
//   - Whole mode is unaffected: the landing's default route points
//     back through the tunnel (landingWGScript PostUp, table 200),
//     so a reply whose destination is the relay IP still arrives
//     at the relay — MASQUERADE only changes the source address.
//     The whole-mode MASQUERADE (-o xrpanel<N>) and this one match
//     disjoint traffic (tunnel subnet vs landing public IP).
//   - The panel's own SSH/probes to the landing are locally
//     originated, so their source is already the relay's egress IP
//     and MASQUERADE is a no-op for them. The egress probe targets
//     the tunnel address 10.99.0.2, which this rule never matches.
func ruleSNATLines(rule *XRRelayRule, landing *XRServer) string {
	var sb strings.Builder
	for _, proto := range ruleDNATProtos(rule) {
		fmt.Fprintf(&sb, "iptables -t nat -C POSTROUTING -p %s -d %s --dport %d -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -p %s -d %s --dport %d -j MASQUERADE || true\n",
			proto, landing.Address, rule.TargetPort, proto, landing.Address, rule.TargetPort)
	}
	return sb.String()
}

// ruleDNATPersistSnippet renders the boot-persistence half of a
// single-port rule's NAT fast path: a per-rule oneshot unit
// (portfwd-<id>-dnat.service) that re-applies the DNAT and SNAT rules
// at boot, plus the immediate application of the same rules (the
// script itself, idempotent). The enable is best-effort — a host
// without systemd only gets a WARN; the live NAT and the forwarder
// still work. The unit keeps its DNAT-era name and the
// DNAT_PERSIST_ENABLED marker so existing log checks keep working.
func ruleDNATPersistSnippet(rule *XRRelayRule, landing *XRServer) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "cat > /usr/local/bin/xrpanel-dnat-%d.sh <<'EOF'\n#!/bin/sh\n%s%sEOF\n", rule.Id, ruleDNATLines(rule, landing), ruleSNATLines(rule, landing))
	fmt.Fprintf(&sb, "chmod +x /usr/local/bin/xrpanel-dnat-%d.sh\n", rule.Id)
	fmt.Fprintf(&sb, "cat > /etc/systemd/system/portfwd-%d-dnat.service <<'EOF'\n[Unit]\nDescription=XRPanel port forward NAT %d -> %s:%d\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/local/bin/xrpanel-dnat-%d.sh\n\n[Install]\nWantedBy=multi-user.target\nEOF\n", rule.Id, rule.ListenPort, landing.Address, rule.TargetPort, rule.Id)
	sb.WriteString("systemctl daemon-reload 2>/dev/null || true\n")
	fmt.Fprintf(&sb, "if systemctl enable portfwd-%d-dnat.service 2>/dev/null; then echo DNAT_PERSIST_ENABLED; else echo \"WARN: could not enable portfwd-%d-dnat.service — DNAT is live now but will not survive a reboot\"; fi\n", rule.Id, rule.Id)
	fmt.Fprintf(&sb, "/usr/local/bin/xrpanel-dnat-%d.sh\n", rule.Id)
	return sb.String()
}

// deployRuleScript builds the relay-side script for one single-port rule:
// install the tool if missing, write systemd unit portfwd-<id>, add
// iptables DNAT (TCP fast path; both protocols when tool=iptables,
// persisted via a per-rule oneshot unit so it survives a reboot) and
// ufw allow, then start and verify the service.
func deployRuleScript(rule *XRRelayRule, landing *XRServer) (string, error) {
	execStart, err := ruleExecStart(rule, landing)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.WriteString("set -e\n")
	sb.WriteString(installToolSnippet)
	sb.WriteString(ruleInstallCall(rule) + "\n")
	if rule.Tool == "realm" {
		fmt.Fprintf(&sb, "mkdir -p /etc/realm\ncat > /etc/realm/rule-%d.toml <<'EOF'\n[[endpoints]]\nlisten = \"0.0.0.0:%d\"\nremote = \"%s:%d\"\nEOF\n", rule.Id, rule.ListenPort, landing.Address, rule.TargetPort)
	}
	if rule.Tool == "socat" {
		fmt.Fprintf(&sb, "cat > /usr/local/bin/xrpanel-socat-%d.sh <<'EOF'\n#!/bin/sh\n", rule.Id)
		if strings.Contains(rule.Protocol, "tcp") {
			fmt.Fprintf(&sb, "socat TCP-LISTEN:%d,fork,reuseaddr TCP:%s:%d &\n", rule.ListenPort, landing.Address, rule.TargetPort)
		}
		if strings.Contains(rule.Protocol, "udp") {
			fmt.Fprintf(&sb, "socat UDP-LISTEN:%d,fork,reuseaddr UDP:%s:%d &\n", rule.ListenPort, landing.Address, rule.TargetPort)
		}
		sb.WriteString("wait\nEOF\n")
		fmt.Fprintf(&sb, "chmod +x /usr/local/bin/xrpanel-socat-%d.sh\n", rule.Id)
	}
	if execStart != "" {
		fmt.Fprintf(&sb, "cat > /etc/systemd/system/portfwd-%d.service <<'EOF'\n[Unit]\nDescription=XRPanel port forward %d -> %s:%d\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=%s\nRestart=on-failure\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\nEOF\n", rule.Id, rule.ListenPort, landing.Address, rule.TargetPort, execStart)
		sb.WriteString("systemctl daemon-reload\n")
		fmt.Fprintf(&sb, "systemctl enable portfwd-%d.service\n", rule.Id)
		fmt.Fprintf(&sb, "systemctl restart portfwd-%d.service\n", rule.Id)
	}
	// iptables DNAT: TCP fast path for every tool; UDP too when the tool
	// is iptables itself (no userspace process exists then). The rules
	// are applied now and persisted via a per-rule oneshot unit, so
	// they survive a reboot (see ruleDNATPersistSnippet). The same
	// script also adds the matching MASQUERADE lines: without them
	// the landing answers the client directly in tunnel mode and the
	// client drops the reply.
	sb.WriteString(ruleDNATPersistSnippet(rule, landing))
	fmt.Fprintf(&sb, "command -v ufw >/dev/null 2>&1 && ufw allow %d/tcp 2>/dev/null || true\n", rule.ListenPort)
	if strings.Contains(rule.Protocol, "udp") {
		fmt.Fprintf(&sb, "command -v ufw >/dev/null 2>&1 && ufw allow %d/udp 2>/dev/null || true\n", rule.ListenPort)
	}
	if execStart != "" {
		fmt.Fprintf(&sb, "systemctl is-active --quiet portfwd-%d.service && echo PORTFWD_ACTIVE || (echo PORTFWD_NOT_ACTIVE; systemctl status portfwd-%d.service --no-pager || true; exit 1)\n", rule.Id, rule.Id)
	}
	sb.WriteString("echo RULE_DEPLOYED\n")
	return sb.String(), nil
}

// DeployRule deploys one single-port relay rule on the relay server.
func (d *Deployer) DeployRule(ctx context.Context, rule *XRRelayRule, relay, landing *XRServer) (string, error) {
	if !rule.Enabled {
		return "", fmt.Errorf("rule is disabled — enable it before deploying")
	}
	script, err := deployRuleScript(rule, landing)
	if err != nil {
		return "", err
	}
	return d.SSH.Run(ctx, relay, script)
}

// CancelRule removes a single-port rule: stop/disable/remove the systemd
// unit, delete the DNAT rules and the ufw allow. keepSNAT lists the
// protocols whose SNAT line another deployed rule still shares (see
// Service.sharedSNATProtos); those lines are left in place.
func (d *Deployer) CancelRule(ctx context.Context, rule *XRRelayRule, relay, landing *XRServer, keepSNAT []string) (string, error) {
	return d.SSH.Run(ctx, relay, cancelRuleScript(rule, landing, keepSNAT))
}

// socks5IsDirect reports whether the filled landing IP is the relay's
// own address. In that case there is no separate landing SOCKS5 to
// chain to; the probe below treats the relay itself as the target
// (and, with no gost listener any more, it will fail unless a SOCKS5
// really runs there — the error says so).
func socks5IsDirect(r *XRSocks5Relay, relay *XRServer) bool {
	ip := strings.TrimSpace(r.SocksIP)
	return ip == "" || ip == strings.TrimSpace(relay.Address)
}

// Socks5TestResult is the outcome of a SOCKS5 connectivity test run on
// the relay server: a TCP connect to the landing SOCKS5 with its latency,
// plus whether the SOCKS5 greeting/auth handshake was verified.
type Socks5TestResult struct {
	Reachable bool   `json:"reachable"`
	LatencyMs int64  `json:"latencyMs"`
	Handshake bool   `json:"handshake"` // true only when the SOCKS5 greeting/auth was verified (needs python3 on the relay)
	Message   string `json:"message"`
}

// socks5LatencyRe extracts latency_ms=<n> from test script output.
var socks5LatencyRe = regexp.MustCompile(`latency_ms=(\d+)`)

// socksProbeScript renders a shell fragment that tests one SOCKS5
// endpoint (TCP connect with latency, then a real SOCKS5 greeting/auth
// handshake when python3 is available). It is the single copy of the
// test logic, shared by the SOCKS5 "测试连接" button / deploy probe
// (socks5TestScript, probed from the relay) and the egress probe
// (egressProbeScript, probed from the panel host): the only differences
// are the target, where it is probed from, and the error wording.
//
// On success the fragment prints SOCKS5_TCP_OK latency_ms=<n>, then
// SOCKS5_HANDSHAKE_OK when the handshake was verified, then
// SOCKS5_TEST_OK latency_ms=<n>. Any failure prints a clear ERROR:
// line naming the stage and exits 1, so under `set -e` a deploy
// aborts before anything is written.
func socksProbeScript(ip string, port int, user, password, targetLabel, source, unreachableHint, handshakeHint string) string {
	var sb strings.Builder
	sb.WriteString("test_start=$(date +%s%N)\n")
	sb.WriteString("if command -v nc >/dev/null 2>&1; then\n")
	fmt.Fprintf(&sb, "  nc -z -w5 %s %d || { echo \"ERROR: %s %s:%d is not reachable %s — %s\"; exit 1; }\n", ip, port, targetLabel, ip, port, source, unreachableHint)
	sb.WriteString("elif command -v python3 >/dev/null 2>&1; then\n")
	fmt.Fprintf(&sb, "  python3 -c \"import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5).close()\" %s %d || { echo \"ERROR: %s %s:%d is not reachable %s — %s\"; exit 1; }\n", ip, port, targetLabel, ip, port, source, unreachableHint)
	sb.WriteString("else\n")
	fmt.Fprintf(&sb, "  timeout 5 bash -c 'cat < /dev/null > /dev/tcp/%s/%d' || { echo \"ERROR: %s %s:%d is not reachable %s (no nc/python3 on this host to probe with, and the /dev/tcp fallback failed) — %s\"; exit 1; }\n", ip, port, targetLabel, ip, port, source, unreachableHint)
	sb.WriteString("fi\n")
	sb.WriteString("test_end=$(date +%s%N)\n")
	sb.WriteString("latency_ms=$(( (test_end - test_start) / 1000000 ))\n")
	sb.WriteString("echo \"SOCKS5_TCP_OK latency_ms=$latency_ms\"\n")
	// SOCKS5 greeting/auth handshake via python3. Credentials are embedded
	// as JSON string literals (valid Python string literals), so any
	// password content survives shell quoting.
	sb.WriteString("if command -v python3 >/dev/null 2>&1; then\n")
	hostJSON, _ := json.Marshal(ip)
	userJSON, _ := json.Marshal(user)
	pwJSON, _ := json.Marshal(password)
	sb.WriteString("python3 <<'PYEOF' || { echo \"ERROR: " + targetLabel + " " + ip + ":" + fmt.Sprint(port) + " is reachable but " + handshakeHint + "\"; exit 1; }\n")
	fmt.Fprintf(&sb, "import socket\nhost = %s\nport = %d\nuser = %s\npw = %s\n", hostJSON, port, userJSON, pwJSON)
	sb.WriteString("s = socket.create_connection((host, port), timeout=5)\n")
	sb.WriteString("try:\n")
	sb.WriteString("    s.sendall(b\"\\x05\\x01\\x02\" if user else b\"\\x05\\x01\\x00\")\n")
	sb.WriteString("    resp = s.recv(2)\n")
	sb.WriteString("    if len(resp) < 2 or resp[0] != 5:\n")
	sb.WriteString("        raise SystemExit(\"not a SOCKS5 server\")\n")
	sb.WriteString("    if resp[1] == 2:\n")
	sb.WriteString("        ub = user.encode()\n")
	sb.WriteString("        pb = pw.encode()\n")
	sb.WriteString("        s.sendall(b\"\\x01\" + bytes([len(ub)]) + ub + bytes([len(pb)]) + pb)\n")
	sb.WriteString("        r2 = s.recv(2)\n")
	sb.WriteString("        if len(r2) < 2 or r2[0] != 1 or r2[1] != 0:\n")
	sb.WriteString("            raise SystemExit(\"SOCKS5 auth failed\")\n")
	sb.WriteString("    elif resp[1] != 0:\n")
	sb.WriteString("        raise SystemExit(\"SOCKS5 auth method not accepted\")\n")
	sb.WriteString("finally:\n")
	sb.WriteString("    s.close()\n")
	sb.WriteString("PYEOF\n")
	sb.WriteString("echo SOCKS5_HANDSHAKE_OK\n")
	sb.WriteString("fi\n")
	sb.WriteString("echo \"SOCKS5_TEST_OK latency_ms=$latency_ms\"\n")
	return sb.String()
}

// socks5TestScript renders a shell fragment that tests the target SOCKS5
// from the relay. It is the single copy of the test logic, shared by the
// deploy probe and the "测试连接" button:
//
//  1. TCP connect to SocksIP:socksPort with latency measurement (nc, then
//     python3, then bash /dev/tcp as fallbacks). Any failure prints a
//     clear ERROR: line naming the stage (unreachable/timeout) and exits
//     1, so under `set -e` the deploy aborts before the unit file is
//     written.
//  2. When python3 is available on the relay, a real SOCKS5 greeting/auth
//     handshake with the form credentials: the target must answer VER 5
//     and accept the auth method, otherwise the script fails with a clear
//     ERROR: line (reachable but not a SOCKS5 server, or credentials
//     rejected). Without python3 this step is skipped and the result
//     reports Handshake=false — TCP reachability is still verified.
//
// On success the fragment prints SOCKS5_TCP_OK latency_ms=<n>, then
// SOCKS5_HANDSHAKE_OK when the handshake was verified, then
// SOCKS5_TEST_OK latency_ms=<n>. In direct mode (landing IP is the
// relay's own IP) the target is the relay's own listener, so the error
// wording says so instead of blaming the landing machine.
func socks5TestScript(r *XRSocks5Relay, relay *XRServer, password string) string {
	ip := strings.TrimSpace(r.SocksIP)
	direct := socks5IsDirect(r, relay)
	target := "landing SOCKS5"
	unreachableHint := "the SOCKS5 on the landing machine is not running, or the landing IP/port is wrong; fix it and deploy again"
	handshakeHint := "did not answer a SOCKS5 handshake, or the account/password was rejected — check that a SOCKS5 server is really running there and the credentials match"
	if direct {
		target = "relay SOCKS5"
		unreachableHint = "the landing IP is the relay itself, but no SOCKS5 runs on the relay — fill in the landing machine's IP"
		handshakeHint = "did not answer a SOCKS5 handshake, or the account/password was rejected"
	}
	return socksProbeScript(ip, r.SocksPort, r.Username, password, target, "from the relay", unreachableHint, handshakeHint)
}

// socks5TestError pulls the clear ERROR: line out of failed test output,
// falling back to the last non-empty line, then the raw error.
func socks5TestError(out string, err error) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "ERROR:") {
			return strings.TrimSpace(line)
		}
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
		return strings.TrimSpace(lines[len(lines)-1])
	}
	if err != nil {
		return err.Error()
	}
	return "SOCKS5 test failed"
}

// TestSocks5 runs the connectivity test on the relay server over SSH and
// parses the result. It deploys nothing: no unit file is written, no
// service is started. An unreachable target or a failed handshake
// returns a clear error naming the stage.
func (d *Deployer) TestSocks5(ctx context.Context, r *XRSocks5Relay, relay *XRServer) (*Socks5TestResult, error) {
	password, err := DecryptSecret(r.PasswordEncrypted)
	if err != nil {
		return nil, err
	}
	script := "set -e\n" + socks5TestScript(r, relay, password)
	out, err := d.SSH.Run(ctx, relay, script)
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
		res.Message = fmt.Sprintf("SOCKS5 reachable, handshake verified, latency %d ms", res.LatencyMs)
	} else {
		res.Message = fmt.Sprintf("SOCKS5 reachable (TCP), latency %d ms — handshake not verified (no python3 on the relay)", res.LatencyMs)
	}
	return res, nil
}

// DeploySocks5 is gone with the gost flow: SOCKS5 by Xray routing
// (option A) needs no listener on the relay, so there is no unit to
// start. Deploying is done by Service.DeploySocks5: probe the landing,
// remove any leftover gost unit, mark the row deployed and reload
// Xray — GetXrayConfig injects the outbound + routing rule from the
// row. CancelSocks5 below only removes the leftover gost unit.

// CancelSocks5 removes the leftover gost unit (if any) from the relay
// server. It is the cleanup half of the old gost flow, kept so
// deploying/cancelling under the Xray-routing flow still stops a unit
// an earlier version left behind. The landing machine is never
// touched: its SOCKS5 was never deployed by the panel, so nothing
// there is stopped or deleted.
func (d *Deployer) CancelSocks5(ctx context.Context, r *XRSocks5Relay, relay *XRServer) (string, error) {
	var sb strings.Builder
	sb.WriteString("set -e\n")
	fmt.Fprintf(&sb, "systemctl disable --now socks5-%d.service 2>/dev/null || true\n", r.Id)
	fmt.Fprintf(&sb, "rm -f /etc/systemd/system/socks5-%d.service\n", r.Id)
	sb.WriteString("systemctl daemon-reload 2>/dev/null || true\n")
	fmt.Fprintf(&sb, "command -v ufw >/dev/null 2>&1 && ufw delete allow %d/tcp 2>/dev/null || true\n", r.SocksPort)
	sb.WriteString("echo SOCKS5_REMOVED\n")
	out, err := d.SSH.Run(ctx, relay, sb.String())
	log := "=== cancel: relay (listener removed) ===\n" + out
	return log, err
}

func cancelRuleScript(rule *XRRelayRule, landing *XRServer, keepSNAT []string) string {
	var sb strings.Builder
	sb.WriteString("set -e\n")
	fmt.Fprintf(&sb, "systemctl disable --now portfwd-%d.service 2>/dev/null || true\n", rule.Id)
	fmt.Fprintf(&sb, "systemctl disable --now portfwd-%d-dnat.service 2>/dev/null || true\n", rule.Id)
	fmt.Fprintf(&sb, "rm -f /etc/systemd/system/portfwd-%d.service /etc/realm/rule-%d.toml /usr/local/bin/xrpanel-socat-%d.sh /etc/systemd/system/portfwd-%d-dnat.service /usr/local/bin/xrpanel-dnat-%d.sh\n", rule.Id, rule.Id, rule.Id, rule.Id, rule.Id)
	sb.WriteString("systemctl daemon-reload 2>/dev/null || true\n")
	for _, proto := range []string{"tcp", "udp"} {
		fmt.Fprintf(&sb, "iptables -t nat -D PREROUTING -p %s --dport %d -j DNAT --to-destination %s:%d 2>/dev/null || true\n", proto, rule.ListenPort, landing.Address, rule.TargetPort)
	}
	// SNAT lines are keyed by (landing, target port, protocol), so
	// two rules to the same landing:port share one identical line.
	// Only delete the protocols no other deployed rule still needs;
	// the DNAT lines above are keyed by listen port instead, so they
	// are never shared and are always deleted.
	for _, proto := range ruleDNATProtos(rule) {
		if keepSNATContains(keepSNAT, proto) {
			continue
		}
		fmt.Fprintf(&sb, "iptables -t nat -D POSTROUTING -p %s -d %s --dport %d -j MASQUERADE 2>/dev/null || true\n", proto, landing.Address, rule.TargetPort)
	}
	fmt.Fprintf(&sb, "command -v ufw >/dev/null 2>&1 && ufw delete allow %d/tcp 2>/dev/null || true\n", rule.ListenPort)
	fmt.Fprintf(&sb, "command -v ufw >/dev/null 2>&1 && ufw delete allow %d/udp 2>/dev/null || true\n", rule.ListenPort)
	sb.WriteString("echo RULE_REMOVED\n")
	return sb.String()
}

// nginxSiteConfig renders an Nginx server block for a proxy entry.
func nginxSiteConfig(p *XRNginxProxy) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# XRPanel proxy %d: %s -> %s:%d (managed, do not edit by hand)\n", p.Id, p.Domain, p.UpstreamAddress, p.UpstreamPort)
	sb.WriteString("server {\n")
	fmt.Fprintf(&sb, "    listen %d;\n", p.ListenPort)
	if p.EnableTLS && p.CertPath != "" && p.KeyPath != "" {
		sb.WriteString("    listen 443 ssl;\n")
		fmt.Fprintf(&sb, "    ssl_certificate %s;\n", p.CertPath)
		fmt.Fprintf(&sb, "    ssl_certificate_key %s;\n", p.KeyPath)
	}
	fmt.Fprintf(&sb, "    server_name %s;\n\n", p.Domain)
	sb.WriteString("    location / {\n")
	fmt.Fprintf(&sb, "        proxy_pass http://%s:%d;\n", p.UpstreamAddress, p.UpstreamPort)
	sb.WriteString("        proxy_set_header Host $host;\n")
	sb.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
	sb.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
	sb.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
	sb.WriteString("        proxy_http_version 1.1;\n")
	sb.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
	sb.WriteString("        proxy_set_header Connection \"upgrade\";\n")
	sb.WriteString("    }\n}\n")
	return sb.String()
}

// DeployNginxProxy writes the site config and reloads Nginx. server == nil
// means the panel host itself; otherwise the config is deployed over SSH.
func (d *Deployer) DeployNginxProxy(ctx context.Context, p *XRNginxProxy, server *XRServer) (string, error) {
	script := "set -e\n" +
		"command -v nginx >/dev/null 2>&1 || { echo \"ERROR: nginx is not installed on this host\"; exit 1; }\n" +
		"mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled\n" +
		"cat > /etc/nginx/sites-available/xrpanel-" + fmt.Sprint(p.Id) + ".conf <<'NGINX_EOF'\n" +
		nginxSiteConfig(p) +
		"NGINX_EOF\n" +
		"ln -sf /etc/nginx/sites-available/xrpanel-" + fmt.Sprint(p.Id) + ".conf /etc/nginx/sites-enabled/xrpanel-" + fmt.Sprint(p.Id) + ".conf\n" +
		"nginx -t\n" +
		"(systemctl reload nginx 2>/dev/null || nginx -s reload)\n" +
		"echo NGINX_PROXY_DEPLOYED\n"
	if server == nil {
		return runLocal(ctx, script)
	}
	return d.SSH.Run(ctx, server, script)
}

// CancelNginxProxy removes the site config and reloads Nginx.
func (d *Deployer) CancelNginxProxy(ctx context.Context, p *XRNginxProxy, server *XRServer) (string, error) {
	script := "set -e\n" +
		"rm -f /etc/nginx/sites-enabled/xrpanel-" + fmt.Sprint(p.Id) + ".conf /etc/nginx/sites-available/xrpanel-" + fmt.Sprint(p.Id) + ".conf\n" +
		"nginx -t 2>/dev/null && (systemctl reload nginx 2>/dev/null || nginx -s reload) || true\n" +
		"echo NGINX_PROXY_REMOVED\n"
	if server == nil {
		return runLocal(ctx, script)
	}
	return d.SSH.Run(ctx, server, script)
}

// runLocal executes a deploy script on the panel host itself (Nginx
// proxies with no remote server). Used only for that one case.
func runLocal(ctx context.Context, script string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-s")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	return string(out), err
}
