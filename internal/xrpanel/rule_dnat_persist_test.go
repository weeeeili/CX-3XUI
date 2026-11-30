package xrpanel

import (
	"strings"
	"testing"
)

func testRule(id int, tool, protocol string, listen, target int) *XRRelayRule {
	return &XRRelayRule{
		Id:         id,
		RelayID:    1,
		LandingID:  2,
		ListenPort: listen,
		TargetPort: target,
		Protocol:   protocol,
		Tool:       tool,
		Enabled:    true,
	}
}

func testLanding() *XRServer {
	return &XRServer{Address: "96.9.228.8"}
}

// The DNAT persistence unit is a per-rule oneshot that re-applies the
// rule's DNAT lines at boot, after the network is up.
func TestRuleDNATPersistSnippet(t *testing.T) {
	rule := testRule(7, "iptables", "tcp+udp", 32865, 59596)
	landing := testLanding()
	script := ruleDNATPersistSnippet(rule, landing)

	for _, want := range []string{
		"/usr/local/bin/xrpanel-dnat-7.sh",
		"portfwd-7-dnat.service",
		"Type=oneshot",
		"RemainAfterExit=yes",
		"After=network-online.target",
		"ExecStart=/usr/local/bin/xrpanel-dnat-7.sh",
		"systemctl enable portfwd-7-dnat.service",
		"DNAT_PERSIST_ENABLED",
		// Both protocols, idempotent -C/-A form, inside the script.
		"iptables -t nat -C PREROUTING -p tcp --dport 32865 -j DNAT --to-destination 96.9.228.8:59596",
		"iptables -t nat -C PREROUTING -p udp --dport 32865 -j DNAT --to-destination 96.9.228.8:59596",
		"iptables -t nat -A PREROUTING -p tcp --dport 32865 -j DNAT --to-destination 96.9.228.8:59596",
		"iptables -t nat -A PREROUTING -p udp --dport 32865 -j DNAT --to-destination 96.9.228.8:59596",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("DNAT persist snippet missing %q\n--- script ---\n%s", want, script)
		}
	}
	// The script is run immediately too, so the DNAT is live without
	// waiting for a reboot.
	if !strings.Contains(script, "/usr/local/bin/xrpanel-dnat-7.sh\n") {
		t.Errorf("DNAT persist snippet does not run the script for live application\n--- script ---\n%s", script)
	}
}

// gost/realm/socat rules cover UDP in userspace, so their DNAT fast
// path is TCP only.
func TestRuleDNATProtos(t *testing.T) {
	cases := []struct {
		tool, protocol string
		want           []string
	}{
		{"gost", "tcp+udp", []string{"tcp"}},
		{"realm", "tcp", []string{"tcp"}},
		{"socat", "udp", []string{"tcp"}},
		{"iptables", "tcp", []string{"tcp"}},
		{"iptables", "tcp+udp", []string{"tcp", "udp"}},
		{"iptables", "udp", []string{"tcp", "udp"}},
	}
	for _, c := range cases {
		got := ruleDNATProtos(testRule(1, c.tool, c.protocol, 10000, 20000))
		if len(got) != len(c.want) {
			t.Fatalf("tool=%s protocol=%s: got protos %v, want %v", c.tool, c.protocol, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("tool=%s protocol=%s: got protos %v, want %v", c.tool, c.protocol, got, c.want)
			}
		}
	}
}

// An iptables-tool rule has no userspace forwarder, so it gets no
// portfwd unit — but it must still get the DNAT persistence unit,
// because the DNAT is its only forwarding mechanism.
func TestDeployRuleScriptIptablesHasDNATUnitButNoForwarder(t *testing.T) {
	rule := testRule(7, "iptables", "tcp+udp", 32865, 59596)
	script, err := deployRuleScript(rule, testLanding())
	if err != nil {
		t.Fatalf("deployRuleScript: %v", err)
	}
	if strings.Contains(script, "portfwd-7.service") {
		t.Errorf("iptables rule must not get a forwarder unit\n--- script ---\n%s", script)
	}
	for _, want := range []string{
		"portfwd-7-dnat.service",
		"/usr/local/bin/xrpanel-dnat-7.sh",
		"iptables -t nat -C PREROUTING -p udp --dport 32865",
		"DNAT_PERSIST_ENABLED",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("iptables deploy script missing %q\n--- script ---\n%s", want, script)
		}
	}
}

// A gost rule gets both: the forwarder unit (survives reboot already)
// and the DNAT persistence unit (restores the TCP fast path).
func TestDeployRuleScriptGostHasBothUnits(t *testing.T) {
	rule := testRule(9, "gost", "tcp+udp", 32865, 59596)
	script, err := deployRuleScript(rule, testLanding())
	if err != nil {
		t.Fatalf("deployRuleScript: %v", err)
	}
	for _, want := range []string{
		"portfwd-9.service",
		"systemctl enable portfwd-9.service",
		"portfwd-9-dnat.service",
		"/usr/local/bin/xrpanel-dnat-9.sh",
		"iptables -t nat -C PREROUTING -p tcp --dport 32865",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("gost deploy script missing %q\n--- script ---\n%s", want, script)
		}
	}
	// UDP is handled by the gost process, so no UDP DNAT line.
	if strings.Contains(script, "-p udp --dport 32865") {
		t.Errorf("gost deploy script must not add a UDP DNAT line\n--- script ---\n%s", script)
	}
}

// Cancelling a rule must remove the persistence too, or the rule
// would come back on the next reboot.
func TestCancelRuleScriptRemovesDNATPersistence(t *testing.T) {
	rule := testRule(7, "iptables", "tcp+udp", 32865, 59596)
	script := cancelRuleScript(rule, testLanding(), nil)
	for _, want := range []string{
		"systemctl disable --now portfwd-7-dnat.service",
		"/etc/systemd/system/portfwd-7-dnat.service",
		"/usr/local/bin/xrpanel-dnat-7.sh",
		// The live DNAT rules are still deleted, both protocols.
		"iptables -t nat -D PREROUTING -p tcp --dport 32865 -j DNAT --to-destination 96.9.228.8:59596",
		"iptables -t nat -D PREROUTING -p udp --dport 32865 -j DNAT --to-destination 96.9.228.8:59596",
		// The forwarder unit cleanup is unchanged.
		"systemctl disable --now portfwd-7.service",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("cancel script missing %q\n--- script ---\n%s", want, script)
		}
	}
}

// Redeploying a rule must be idempotent: the generated script is
// byte-identical, and no DNAT line appears twice (the -C check would
// also guard the live system, but the script itself must not
// duplicate).
func TestDeployRuleScriptIdempotent(t *testing.T) {
	rule := testRule(7, "iptables", "tcp+udp", 32865, 59596)
	landing := testLanding()
	first, err := deployRuleScript(rule, landing)
	if err != nil {
		t.Fatalf("deployRuleScript: %v", err)
	}
	second, err := deployRuleScript(rule, landing)
	if err != nil {
		t.Fatalf("deployRuleScript: %v", err)
	}
	if first != second {
		t.Fatalf("redeploy generated a different script")
	}
	for _, line := range []string{
		"iptables -t nat -C PREROUTING -p tcp --dport 32865 -j DNAT --to-destination 96.9.228.8:59596",
		"iptables -t nat -C PREROUTING -p udp --dport 32865 -j DNAT --to-destination 96.9.228.8:59596",
	} {
		if n := strings.Count(first, line); n != 1 {
			t.Errorf("DNAT line %q appears %d times, want exactly 1", line, n)
		}
	}
	if n := strings.Count(first, "cat > /etc/systemd/system/portfwd-7-dnat.service"); n != 1 {
		t.Errorf("DNAT unit heredoc appears %d times, want exactly 1", n)
	}
}
