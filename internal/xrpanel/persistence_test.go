package xrpanel

import (
	"context"
	"strings"
	"testing"
)

// Tunnel boot persistence (2026-11-29): a deploy used to be
// runtime-only — wg-quick up + iptables/ip-rule commands, nothing
// enabled at boot — so the 2026-11-28 zoro reboot dropped the tunnel
// (wg show empty, no xrpanel0) and every HK node went down until
// someone clicked 更新绑定. These tests lock the fix in: deploy
// enables wg-quick@<interface> on both ends (both modes), the
// whole-mode runtime state lives in the WG config's PostUp/PostDown
// (so wg-quick@ replays it at boot), the relay's sysctls are pinned
// to /etc/sysctl.d, cancel disables the unit again, and the egress
// gost unit waits for its tunnel.

func TestRelayWGScriptEnablesWGQuickAtBoot(t *testing.T) {
	for _, tc := range []struct {
		mode  string
		idx   int
		iface string
	}{
		{BindingModeTunnel, 0, "xrpanel0"},
		{BindingModeWhole, 0, "xrpanel0"},
		{BindingModeTunnel, 1, "xrpanel1"},
		{BindingModeWhole, 1, "xrpanel1"},
	} {
		b := &XRRelayBinding{WGPort: 51820 + tc.idx, Mode: tc.mode}
		tp, err := TunnelParamsForIndex(tc.idx)
		if err != nil {
			t.Fatal(err)
		}
		script := relayWGScript(b, "relay-priv", "landing-pub", []int{3500}, b.EffectiveMode(), tp, false)
		want := "systemctl enable wg-quick@" + tc.iface
		if !strings.Contains(script, want) {
			t.Fatalf("mode=%s index=%d: relay script must enable the tunnel at boot (%s):\n%s", tc.mode, tc.idx, want, script)
		}
		if !strings.Contains(script, "WG_PERSIST_ENABLED") {
			t.Fatalf("mode=%s index=%d: relay script must report WG_PERSIST_ENABLED:\n%s", tc.mode, tc.idx, script)
		}
		// Per-binding isolation: enabling this binding must never
		// mention another binding's interface.
		other := "xrpanel0"
		if tc.idx == 0 {
			other = "xrpanel1"
		}
		if strings.Contains(script, "systemctl enable wg-quick@"+other) {
			t.Fatalf("mode=%s index=%d: relay script must not enable another binding's interface %s:\n%s", tc.mode, tc.idx, other, script)
		}
		// Enable must come after the tunnel is proven up, so a
		// broken config is never persisted.
		if strings.Index(script, "wg-quick up "+tc.iface) > strings.Index(script, want) {
			t.Fatalf("mode=%s index=%d: enable must run after wg-quick up:\n%s", tc.mode, tc.idx, script)
		}
		// The relay's runtime sysctls must be pinned for reboot.
		for _, line := range []string{
			"/etc/sysctl.d/99-xrpanel.conf",
			"net.ipv4.ip_forward=1",
			"net.ipv4.conf.all.src_valid_mark=1",
		} {
			if !strings.Contains(script, line) {
				t.Fatalf("mode=%s index=%d: relay script must persist sysctls (%s):\n%s", tc.mode, tc.idx, line, script)
			}
		}
	}
}

func TestLandingWGScriptEnablesWGQuickAtBoot(t *testing.T) {
	for _, tc := range []struct {
		mode  string
		idx   int
		iface string
	}{
		{BindingModeTunnel, 0, "xrpanel0"},
		{BindingModeWhole, 1, "xrpanel1"},
	} {
		b := &XRRelayBinding{WGPort: 51820 + tc.idx, Mode: tc.mode}
		relay := &XRServer{Address: "72.249.207.160"}
		tp, err := TunnelParamsForIndex(tc.idx)
		if err != nil {
			t.Fatal(err)
		}
		script := landingWGScript(b, relay, "landing-priv", "relay-pub", b.EffectiveMode(), tp)
		want := "systemctl enable wg-quick@" + tc.iface
		if !strings.Contains(script, want) {
			t.Fatalf("mode=%s index=%d: landing script must enable the tunnel at boot (%s):\n%s", tc.mode, tc.idx, want, script)
		}
		if !strings.Contains(script, "WG_PERSIST_ENABLED") {
			t.Fatalf("mode=%s index=%d: landing script must report WG_PERSIST_ENABLED:\n%s", tc.mode, tc.idx, script)
		}
	}
}

// TestWholeModeRuntimeStateLivesInWGConfig pins the reason the
// enable alone is enough for whole mode: the DNAT chain, MASQUERADE
// and table-200 rules are written into the WG config as
// PostUp/PostDown, so wg-quick@ replays them when it brings the
// interface up at boot. If any of them ever moved back to a bare
// runtime-only command, this test fails.
func TestWholeModeRuntimeStateLivesInWGConfig(t *testing.T) {
	b := &XRRelayBinding{WGPort: 51820, Mode: BindingModeWhole}
	tp, err := TunnelParamsForIndex(0)
	if err != nil {
		t.Fatal(err)
	}
	relay := relayWGScript(b, "relay-priv", "landing-pub", []int{3500}, b.EffectiveMode(), tp, false)
	for _, line := range []string{
		"PostUp = iptables -t nat -N XR-RELAY",
		"PostUp = iptables -t nat -C POSTROUTING -o xrpanel0 -j MASQUERADE",
		"PostDown = iptables -t nat -F XR-RELAY",
	} {
		if !strings.Contains(relay, line) {
			t.Fatalf("whole-mode relay config must replay %q via PostUp/PostDown:\n%s", line, relay)
		}
	}
	landing := landingWGScript(b, &XRServer{Address: "72.249.207.160"}, "landing-priv", "relay-pub", b.EffectiveMode(), tp)
	for _, line := range []string{
		"PostUp = ip rule add from 10.99.0.2 table 200",
		"PostUp = ip route add default via 10.99.0.1 dev xrpanel0 table 200",
		"PostDown = ip rule del from 10.99.0.2 table 200",
	} {
		if !strings.Contains(landing, line) {
			t.Fatalf("whole-mode landing config must replay %q via PostUp/PostDown:\n%s", line, landing)
		}
	}
}

func TestCancelBindingScriptsDisableWGQuick(t *testing.T) {
	for _, mode := range []string{BindingModeTunnel, BindingModeWhole} {
		b := &XRRelayBinding{WGPort: 51821, Mode: mode}
		tp, err := TunnelParamsForIndex(1)
		if err != nil {
			t.Fatal(err)
		}
		for _, script := range []string{
			cancelBindingLandingScript(b, tp),
			cancelBindingRelayScript(b, tp),
		} {
			if !strings.Contains(script, "systemctl disable wg-quick@xrpanel1") {
				t.Fatalf("mode=%s: cancel must disable the boot unit so a reboot cannot resurrect the tunnel:\n%s", mode, script)
			}
			if !strings.Contains(script, "rm -f /etc/wireguard/xrpanel1.conf") {
				t.Fatalf("mode=%s: cancel must remove the tunnel config:\n%s", mode, script)
			}
			if strings.Contains(script, "systemctl enable wg-quick@") {
				t.Fatalf("mode=%s: cancel must never enable anything:\n%s", mode, script)
			}
		}
	}
	// Tunnel-mode cancel still leaves the shared XR-RELAY chain alone.
	b := &XRRelayBinding{WGPort: 51821, Mode: BindingModeTunnel}
	tp, _ := TunnelParamsForIndex(1)
	if strings.Contains(cancelBindingRelayScript(b, tp), "iptables -t nat -X XR-RELAY") {
		t.Fatalf("tunnel-mode cancel must not delete the shared XR-RELAY chain")
	}
}

func TestEgressDeployScriptWaitsForTunnel(t *testing.T) {
	eg := &XREgress{Id: 8, ServerId: 3, SocksPort: 1080, Username: "egress"}
	tp, err := TunnelParamsForIndex(1)
	if err != nil {
		t.Fatal(err)
	}
	script := egressDeployScript(eg, "secret-2", "10.99.0.6", tp)
	if !strings.Contains(script, "After=network-online.target wg-quick@xrpanel1.service") {
		t.Fatalf("egress unit must start after its binding's tunnel:\n%s", script)
	}
	if !strings.Contains(script, "Wants=network-online.target wg-quick@xrpanel1.service") {
		t.Fatalf("egress unit must want its binding's tunnel:\n%s", script)
	}
	if !strings.Contains(script, "Restart=always") {
		t.Fatalf("egress unit must keep Restart=always as the second line of defence:\n%s", script)
	}
	if !strings.Contains(script, "socks5://egress:secret-2@10.99.0.6:1080") {
		t.Fatalf("egress deploy must still bind its own tunnel address:\n%s", script)
	}
	// Index 0 orders after xrpanel0, not a hardcoded name.
	tp0, _ := TunnelParamsForIndex(0)
	if !strings.Contains(egressDeployScript(eg, "secret-2", "10.99.0.2", tp0), "After=network-online.target wg-quick@xrpanel0.service") {
		t.Fatalf("index-0 egress unit must order after wg-quick@xrpanel0")
	}
}

// TestUpdateBindingDeployEnablesPersistence is the service-level
// proof for the greencloud path: an old binding deployed with a
// binary that never enabled anything gains persistence from a single
// 更新绑定 (UpdateBindingDeploy re-runs the deploy), and running it
// again is a harmless refresh — the enable is in both runs.
func TestUpdateBindingDeployEnablesPersistence(t *testing.T) {
	svc, _, landing, fake, _ := migrationTestSetup(t)
	var b XRRelayBinding
	if err := svc.DB.Where("landing_id = ?", landing.Id).First(&b).Error; err != nil {
		t.Fatalf("load binding: %v", err)
	}
	for run := 1; run <= 2; run++ {
		row, err := svc.UpdateBindingDeploy(context.Background(), b.Id)
		if err != nil {
			t.Fatalf("run %d: UpdateBindingDeploy: %v", run, err)
		}
		if row.Status != StatusDeployed {
			t.Fatalf("run %d: status = %q, want deployed", run, row.Status)
		}
	}
	relayRuns, landingRuns := 0, 0
	for _, s := range fake.scripts {
		if strings.Contains(s, "Address = 10.99.0.1") {
			relayRuns++
			if !strings.Contains(s, "systemctl enable wg-quick@xrpanel0") {
				t.Fatalf("relay deploy must enable wg-quick@xrpanel0:\n%s", s)
			}
		}
		if strings.Contains(s, "Address = 10.99.0.2") {
			landingRuns++
			if !strings.Contains(s, "systemctl enable wg-quick@xrpanel0") {
				t.Fatalf("landing deploy must enable wg-quick@xrpanel0:\n%s", s)
			}
		}
	}
	if relayRuns != 2 || landingRuns != 2 {
		t.Fatalf("two updates must run both deploy steps twice, relay=%d landing=%d", relayRuns, landingRuns)
	}
}

// TestCancelBindingDisablesPersistence is the other half: cancelling
// a binding must disable the boot unit on both ends, so a reboot
// after cancel never brings the tunnel back.
func TestCancelBindingDisablesPersistence(t *testing.T) {
	svc, _, landing, fake, _ := migrationTestSetup(t)
	var b XRRelayBinding
	if err := svc.DB.Where("landing_id = ?", landing.Id).First(&b).Error; err != nil {
		t.Fatalf("load binding: %v", err)
	}
	row, err := svc.CancelBinding(context.Background(), b.Id)
	if err != nil {
		t.Fatalf("CancelBinding: %v", err)
	}
	if row.Status != StatusPending {
		t.Fatalf("status = %q, want pending", row.Status)
	}
	disables := 0
	for _, s := range fake.scripts {
		if strings.Contains(s, "systemctl disable wg-quick@xrpanel0") {
			disables++
			if !strings.Contains(s, "rm -f /etc/wireguard/xrpanel0.conf") {
				t.Fatalf("cancel must also remove the tunnel config:\n%s", s)
			}
		}
	}
	if disables != 2 {
		t.Fatalf("cancel must disable the boot unit on both ends, got %d scripts", disables)
	}
}
