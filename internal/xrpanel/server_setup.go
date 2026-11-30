// Package xrpanel — per-server one-click setup (server_setup.go).
//
// Two buttons live under every server on the Servers page, so a fresh
// server can host nodes without a 3x-ui install first:
//
//  1. "一键开启 BBR+fq" — SSH to the server, set
//     net.core.default_qdisc=fq and net.ipv4.tcp_congestion_control=bbr,
//     apply them live, and verify the running value really is bbr.
//     Idempotent: if the kernel already reports bbr, nothing is changed
//     and the result says so.
//  2. "一键安装 Xray+sing-box" — SSH to the server and install the two
//     standalone cores from their official GitHub releases, no 3x-ui
//     install required. Binaries land at
//     /usr/local/x-ui/bin/xray-linux-amd64 and
//     /usr/local/x-ui/bin/sing-box-linux-amd64 (the same paths the remote
//     inbound deployer looks for first), plus /usr/local/bin symlinks,
//     as was done by hand on greencloud. Each step echoes a marker, and
//     any failing step aborts with its name in the output — a partial
//     install is never reported as success.
//
// Version choice (state it plainly, don't guess silently):
//   - Xray is pinned to v26.10.31, the version the panel host itself
//     runs (see XRPanel-CHANGELOG: the 3-feature build ships Xray
//     26.10.31), so remote nodes behave identically to local ones.
//   - sing-box has no version pinned anywhere in the panel (greencloud
//     never had one), so the script resolves the latest stable release
//     from the GitHub API at install time and falls back to v1.11.14
//     (the last confirmed stable 1.11.x) if the API is unreachable.
//     The resolved tag is echoed as XR_SINGBOX_TAG and the verified
//     version is reported back, so the admin always sees what landed.
//   - This is a separate explicit button. It is NOT wired into the
//     Hysteria2 deploy path: the user deferred sing-box auto-install
//     (2026-11-28 01:34), so a Hysteria2 deploy on a server without
//     sing-box still fails clearly, as before.
//
// Both operations run over the stored XRPanel SSH credentials
// (SystemSSHRunner) and store their last status + full log on the
// XRServer row (SetupStatus / SetupLog) so the UI can show the result
// after a refresh; the API response also carries the parsed result.
package xrpanel

import (
	"context"
	"fmt"
	"strings"
)

// DefaultXrayVersion is the pinned Xray release installed by
// "一键安装 Xray+sing-box" (see the version note above).
const DefaultXrayVersion = "v26.10.31"

// DefaultSingBoxVersion is the fallback sing-box release used only when
// the GitHub latest-release API cannot be reached at install time.
const DefaultSingBoxVersion = "1.11.14"

// ServerSetupResult is the parsed outcome of a one-click server setup
// operation, returned to the UI and stored (status + log) on the server
// row. Log is the raw remote output (truncated by storeServerSetup).
type ServerSetupResult struct {
	ServerID       int    `json:"serverId"`
	ServerName     string `json:"serverName"`
	AlreadyEnabled bool   `json:"alreadyEnabled,omitempty"`
	BBR            string `json:"bbr,omitempty"`
	Qdisc          string `json:"qdisc,omitempty"`
	XrayVersion    string `json:"xrayVersion,omitempty"`
	SingBoxVersion string `json:"singBoxVersion,omitempty"`
	Log            string `json:"log,omitempty"`
}

// buildBBRScript returns the idempotent BBR+fq enable script. It never
// reboots: the values are applied live with sysctl -w and persisted in
// /etc/sysctl.conf. Markers: XR_BBR_ALREADY (already bbr, no change),
// XR_BBR_CC=<value>, XR_BBR_QDISC=<value>, XR_BBR_OK, XR_BBR_FAILED.
func buildBBRScript() string {
	return `set -e
echo XR_BBR_START
if ! grep -q bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
  modprobe tcp_bbr 2>/dev/null || true
fi
if ! grep -q bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
  echo "XR_BBR_FAILED kernel does not support BBR (tcp_bbr not available in tcp_available_congestion_control)"
  exit 1
fi
CURR=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "")
if [ "$CURR" = "bbr" ]; then
  echo XR_BBR_ALREADY
  echo "XR_BBR_CC=bbr"
  echo "XR_BBR_QDISC=$(sysctl -n net.core.default_qdisc 2>/dev/null || echo unknown)"
  exit 0
fi
grep -q '^net.core.default_qdisc' /etc/sysctl.conf 2>/dev/null && sed -i 's/^net.core.default_qdisc.*/net.core.default_qdisc=fq/' /etc/sysctl.conf || echo 'net.core.default_qdisc=fq' >> /etc/sysctl.conf
grep -q '^net.ipv4.tcp_congestion_control' /etc/sysctl.conf 2>/dev/null && sed -i 's/^net.ipv4.tcp_congestion_control.*/net.ipv4.tcp_congestion_control=bbr/' /etc/sysctl.conf || echo 'net.ipv4.tcp_congestion_control=bbr' >> /etc/sysctl.conf
sysctl -w net.core.default_qdisc=fq
sysctl -w net.ipv4.tcp_congestion_control=bbr
sysctl -p 2>/dev/null || true
CC=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "")
echo "XR_BBR_CC=$CC"
echo "XR_BBR_QDISC=$(sysctl -n net.core.default_qdisc 2>/dev/null || echo unknown)"
if [ "$CC" != "bbr" ]; then
  echo "XR_BBR_FAILED sysctl still reports $CC after applying bbr"
  exit 1
fi
echo XR_BBR_OK
`
}

// parseBBRStatus extracts the congestion control, qdisc and
// already-enabled flag from a BBR script run.
func parseBBRStatus(out string) (cc, qdisc string, already bool) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "XR_BBR_CC="); ok {
			cc = strings.TrimSpace(v)
			continue
		}
		if v, ok := strings.CutPrefix(line, "XR_BBR_QDISC="); ok {
			qdisc = strings.TrimSpace(v)
			continue
		}
		if line == "XR_BBR_ALREADY" {
			already = true
		}
	}
	return cc, qdisc, already
}

// buildInstallCoresScript returns the standalone Xray + sing-box install
// script. Steps are marked XR_STEP=<name> and a failure aborts with
// XR_STEP_FAILED <step> — the service layer refuses to report success
// unless both binaries verify afterwards. Binaries already present and
// executable are skipped (XR_XRAY_SKIP / XR_SINGBOX_SKIP), so re-running
// the button is safe. No 3x-ui install, no panel, no systemd unit is
// created here: this only puts the two cores where the remote inbound
// deployer looks for them.
func buildInstallCoresScript() string {
	var sb strings.Builder
	sb.WriteString("set -e\n")
	sb.WriteString("echo XR_CORES_START\n")
	sb.WriteString("ARCH=$(uname -m)\n")
	sb.WriteString("case \"$ARCH\" in\n")
	sb.WriteString("  x86_64|amd64) XARCH=64; SARCH=amd64;;\n")
	sb.WriteString("  aarch64|arm64) XARCH=arm64-v8a; SARCH=arm64;;\n")
	sb.WriteString("  *) echo \"XR_STEP_FAILED unsupported arch: $ARCH\"; exit 1;;\n")
	sb.WriteString("esac\n")
	sb.WriteString("mkdir -p /usr/local/x-ui/bin /usr/local/bin /tmp/xrpanel-cores\n")
	sb.WriteString("cd /tmp/xrpanel-cores\n")
	sb.WriteString("for t in curl unzip tar; do\n")
	sb.WriteString("  if ! command -v $t >/dev/null 2>&1; then\n")
	sb.WriteString("    echo \"XR_STEP=install-tools-$t\"\n")
	sb.WriteString("    if command -v apt-get >/dev/null 2>&1; then\n")
	sb.WriteString("      DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl unzip tar || { echo \"XR_STEP_FAILED install $t via apt-get\"; exit 1; }\n")
	sb.WriteString("    else\n")
	sb.WriteString("      echo \"XR_STEP_FAILED missing tool $t and no apt-get to install it\"; exit 1\n")
	sb.WriteString("    fi\n")
	sb.WriteString("  fi\n")
	sb.WriteString("done\n")
	// Xray, pinned to the panel's version.
	sb.WriteString("echo XR_STEP=xray\n")
	sb.WriteString("if [ -x /usr/local/x-ui/bin/xray-linux-amd64 ]; then\n")
	sb.WriteString("  echo XR_XRAY_SKIP\n")
	sb.WriteString("else\n")
	fmt.Fprintf(&sb, "  curl -fL -o xray.zip \"https://github.com/XTLS/Xray-core/releases/download/%s/Xray-linux-${XARCH}.zip\" || { echo \"XR_STEP_FAILED download Xray %s\"; exit 1; }\n", DefaultXrayVersion, DefaultXrayVersion)
	sb.WriteString("  unzip -o -q xray.zip xray || { echo \"XR_STEP_FAILED unzip Xray\"; exit 1; }\n")
	sb.WriteString("  install -m 0755 xray /usr/local/x-ui/bin/xray-linux-amd64 || { echo \"XR_STEP_FAILED install Xray binary\"; exit 1; }\n")
	sb.WriteString("fi\n")
	sb.WriteString("ln -sf /usr/local/x-ui/bin/xray-linux-amd64 /usr/local/x-ui/bin/xray\n")
	sb.WriteString("ln -sf /usr/local/x-ui/bin/xray-linux-amd64 /usr/local/bin/xray\n")
	// sing-box, latest stable resolved at install time, pinned fallback.
	sb.WriteString("echo XR_STEP=sing-box\n")
	fmt.Fprintf(&sb, "SB_TAG=$(curl -fsSL https://api.github.com/repos/SagerNet/sing-box/releases/latest 2>/dev/null | grep -m1 '\"tag_name\"' | sed -E 's/.*\"v?([^\"]+)\".*/\\1/')\n")
	fmt.Fprintf(&sb, "[ -n \"$SB_TAG\" ] || SB_TAG=%q\n", DefaultSingBoxVersion)
	sb.WriteString("echo \"XR_SINGBOX_TAG=$SB_TAG\"\n")
	sb.WriteString("if [ -x /usr/local/x-ui/bin/sing-box-linux-amd64 ]; then\n")
	sb.WriteString("  echo XR_SINGBOX_SKIP\n")
	sb.WriteString("else\n")
	sb.WriteString("  curl -fL -o sing-box.tar.gz \"https://github.com/SagerNet/sing-box/releases/download/v${SB_TAG}/sing-box-${SB_TAG}-linux-${SARCH}.tar.gz\" || { echo \"XR_STEP_FAILED download sing-box v${SB_TAG}\"; exit 1; }\n")
	sb.WriteString("  tar xzf sing-box.tar.gz || { echo \"XR_STEP_FAILED extract sing-box\"; exit 1; }\n")
	sb.WriteString("  install -m 0755 \"sing-box-${SB_TAG}-linux-${SARCH}/sing-box\" /usr/local/x-ui/bin/sing-box-linux-amd64 || { echo \"XR_STEP_FAILED install sing-box binary\"; exit 1; }\n")
	sb.WriteString("fi\n")
	sb.WriteString("ln -sf /usr/local/x-ui/bin/sing-box-linux-amd64 /usr/local/x-ui/bin/sing-box\n")
	sb.WriteString("ln -sf /usr/local/x-ui/bin/sing-box-linux-amd64 /usr/local/bin/sing-box\n")
	// Verify both binaries actually run; report their real versions.
	sb.WriteString("XV=$(/usr/local/x-ui/bin/xray-linux-amd64 version 2>/dev/null | head -n 1 | awk '{print $2}')\n")
	sb.WriteString("SV=$(/usr/local/x-ui/bin/sing-box-linux-amd64 version 2>/dev/null | head -n 1 | awk '{print $3}')\n")
	sb.WriteString("echo \"XR_XRAY_VERSION=$XV\"\n")
	sb.WriteString("echo \"XR_SINGBOX_VERSION=$SV\"\n")
	sb.WriteString("[ -n \"$XV\" ] || { echo \"XR_STEP_FAILED xray version check\"; exit 1; }\n")
	sb.WriteString("[ -n \"$SV\" ] || { echo \"XR_STEP_FAILED sing-box version check\"; exit 1; }\n")
	sb.WriteString("echo XR_CORES_OK\n")
	return sb.String()
}

// parseCoreVersions extracts the verified Xray / sing-box versions from
// an install-cores script run.
func parseCoreVersions(out string) (xray, singbox string) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "XR_XRAY_VERSION="); ok {
			xray = strings.TrimSpace(v)
			continue
		}
		if v, ok := strings.CutPrefix(line, "XR_SINGBOX_VERSION="); ok {
			singbox = strings.TrimSpace(v)
		}
	}
	return xray, singbox
}

// storeServerSetup records the last setup operation's status + log on
// the server row. Status is a short tag ("bbr-ok", "bbr-already",
// "bbr-failed", "cores-ok", "cores-failed"); the full log is truncated
// like every other deploy log in this package.
func (s *Service) storeServerSetup(id int, status, log string) {
	_ = s.DB.Model(&XRServer{}).Where("id = ?", id).Updates(map[string]any{
		"setup_status": status,
		"setup_log":    truncateLog(log),
	}).Error
}

// loadSetupServer loads a server for a setup operation and enforces the
// one precondition both buttons share: an SSH credential must be stored.
func (s *Service) loadSetupServer(id int) (*XRServer, error) {
	row, err := s.GetServer(id)
	if err != nil {
		return nil, err
	}
	if !row.AuthConfigured() {
		return nil, fmt.Errorf("server %q has no SSH credential configured — add a password or private key first", row.Name)
	}
	return row, nil
}

// EnableBBR runs "一键开启 BBR+fq" on one server. Already-bbr is a
// success with AlreadyEnabled set; anything else that does not end with
// the kernel reporting bbr is an error carrying the full remote output.
func (s *Service) EnableBBR(ctx context.Context, id int) (*ServerSetupResult, error) {
	row, err := s.loadSetupServer(id)
	if err != nil {
		return nil, err
	}
	out, runErr := s.Deployer.SSH.Run(ctx, row, buildBBRScript())
	res := &ServerSetupResult{ServerID: row.Id, ServerName: row.Name, Log: out}
	if runErr != nil {
		s.storeServerSetup(id, "bbr-failed", out)
		return nil, fmt.Errorf("enable BBR on %q failed: %w\n%s", row.Name, runErr, out)
	}
	cc, qdisc, already := parseBBRStatus(out)
	res.BBR, res.Qdisc, res.AlreadyEnabled = cc, qdisc, already
	if cc != "bbr" {
		s.storeServerSetup(id, "bbr-failed", out)
		return nil, fmt.Errorf("enable BBR on %q failed: kernel still reports congestion control %q, not bbr\n%s", row.Name, cc, out)
	}
	if already {
		s.storeServerSetup(id, "bbr-already", out)
	} else {
		s.storeServerSetup(id, "bbr-ok", out)
	}
	return res, nil
}

// InstallCores runs "一键安装 Xray+sing-box" on one server. It only
// reports success when both binaries verify afterwards; a download,
// extract, install or version-check failure returns the exact failing
// step and the full remote output, and the stored status is
// "cores-failed". This is an explicit button only — it is not called
// from the Hysteria2 deploy path.
func (s *Service) InstallCores(ctx context.Context, id int) (*ServerSetupResult, error) {
	row, err := s.loadSetupServer(id)
	if err != nil {
		return nil, err
	}
	out, runErr := s.Deployer.SSH.Run(ctx, row, buildInstallCoresScript())
	res := &ServerSetupResult{ServerID: row.Id, ServerName: row.Name, Log: out}
	if runErr != nil {
		s.storeServerSetup(id, "cores-failed", out)
		return nil, fmt.Errorf("install Xray+sing-box on %q failed: %w\n%s", row.Name, runErr, out)
	}
	xv, sv := parseCoreVersions(out)
	res.XrayVersion, res.SingBoxVersion = xv, sv
	if xv == "" || sv == "" {
		s.storeServerSetup(id, "cores-failed", out)
		return nil, fmt.Errorf("install Xray+sing-box on %q is incomplete (partial install is not success): xray version %q, sing-box version %q\n%s", row.Name, xv, sv, out)
	}
	s.storeServerSetup(id, "cores-ok", out)
	return res, nil
}
