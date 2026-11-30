package xrpanel

import (
	"context"
	"strings"
	"testing"
)

// The SNAT (MASQUERADE) lines are the reply half of the DNAT fast
// path: DNAT alone rewrites the destination to the landing's public
// IP, so in tunnel mode the landing answers the client directly and
// the client drops the reply — the connection opens but never
// receives a banner. The MASQUERADE rewrites the source to the
// relay, so replies come back through the relay.

func TestRuleSNATLines(t *testing.T) {
	landing := testLanding()
	// iptables tool, tcp+udp: both protocols get a SNAT line.
	lines := ruleSNATLines(testRule(7, "iptables", "tcp+udp", 32865, 59596), landing)
	for _, want := range []string{
		"iptables -t nat -C POSTROUTING -p tcp -d 96.9.228.8 --dport 59596 -j MASQUERADE",
		"iptables -t nat -C POSTROUTING -p udp -d 96.9.228.8 --dport 59596 -j MASQUERADE",
		"iptables -t nat -A POSTROUTING -p tcp -d 96.9.228.8 --dport 59596 -j MASQUERADE",
		"iptables -t nat -A POSTROUTING -p udp -d 96.9.228.8 --dport 59596 -j MASQUERADE",
	} {
		if !strings.Contains(lines, want) {
			t.Errorf("SNAT lines missing %q\n--- lines ---\n%s", want, lines)
		}
	}
	// gost/realm/socat cover UDP in userspace: TCP only, same as DNAT.
	lines = ruleSNATLines(testRule(9, "gost", "tcp+udp", 32865, 59596), landing)
	if !strings.Contains(lines, "-p tcp -d 96.9.228.8 --dport 59596 -j MASQUERADE") {
		t.Errorf("gost rule must get a TCP SNAT line\n--- lines ---\n%s", lines)
	}
	if strings.Contains(lines, "-p udp ") {
		t.Errorf("gost rule must not get a UDP SNAT line\n--- lines ---\n%s", lines)
	}
}

// The SNAT lines live in the same per-rule script and unit as the
// DNAT lines, so a redeploy (or a reboot replay) restores both.
func TestRuleSNATLinesInPersistScript(t *testing.T) {
	rule := testRule(7, "iptables", "tcp+udp", 32865, 59596)
	script := ruleDNATPersistSnippet(rule, testLanding())
	for _, want := range []string{
		"iptables -t nat -C POSTROUTING -p tcp -d 96.9.228.8 --dport 59596 -j MASQUERADE",
		"iptables -t nat -C POSTROUTING -p udp -d 96.9.228.8 --dport 59596 -j MASQUERADE",
		"iptables -t nat -A POSTROUTING -p tcp -d 96.9.228.8 --dport 59596 -j MASQUERADE",
		"DNAT_PERSIST_ENABLED",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("persist snippet missing %q\n--- script ---\n%s", want, script)
		}
	}
}

// Redeploying a rule must be idempotent: the generated script is
// byte-identical, and no SNAT line appears twice.
func TestDeployRuleScriptIdempotentSNAT(t *testing.T) {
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
		"iptables -t nat -C POSTROUTING -p tcp -d 96.9.228.8 --dport 59596 -j MASQUERADE",
		"iptables -t nat -C POSTROUTING -p udp -d 96.9.228.8 --dport 59596 -j MASQUERADE",
	} {
		if n := strings.Count(first, line); n != 1 {
			t.Errorf("SNAT line %q appears %d times, want exactly 1", line, n)
		}
	}
}

// Cancelling a rule with no sharers deletes its SNAT lines.
func TestCancelRuleScriptDeletesSNATWhenExclusive(t *testing.T) {
	rule := testRule(7, "iptables", "tcp+udp", 32865, 59596)
	script := cancelRuleScript(rule, testLanding(), nil)
	for _, want := range []string{
		"iptables -t nat -D POSTROUTING -p tcp -d 96.9.228.8 --dport 59596 -j MASQUERADE",
		"iptables -t nat -D POSTROUTING -p udp -d 96.9.228.8 --dport 59596 -j MASQUERADE",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("cancel script missing %q\n--- script ---\n%s", want, script)
		}
	}
}

// Cancelling a rule whose TCP SNAT line another rule still shares
// keeps that line and deletes only the unshared UDP one.
func TestCancelRuleScriptKeepsSharedSNAT(t *testing.T) {
	rule := testRule(7, "iptables", "tcp+udp", 32865, 59596)
	script := cancelRuleScript(rule, testLanding(), []string{"tcp"})
	if strings.Contains(script, "iptables -t nat -D POSTROUTING -p tcp -d 96.9.228.8 --dport 59596 -j MASQUERADE") {
		t.Errorf("cancel script must keep the shared TCP SNAT line\n--- script ---\n%s", script)
	}
	if !strings.Contains(script, "iptables -t nat -D POSTROUTING -p udp -d 96.9.228.8 --dport 59596 -j MASQUERADE") {
		t.Errorf("cancel script must still delete the unshared UDP SNAT line\n--- script ---\n%s", script)
	}
}

// --- service layer: the sharing decision comes from the database ---

// Two deployed rules to the same landing:port share one TCP SNAT
// line (rule A is iptables tcp+udp, rule B is gost tcp-only). Cancelling
// A keeps the TCP line (B still needs it) and deletes the UDP line;
// cancelling B afterwards deletes the TCP line (last sharer gone).
func TestCancelRuleKeepsSharedSNAT(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	relay := testServerWithCreds(t, db, "zoro", "72.249.207.160", 11809)
	landing := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)

	mkRule := func(tool, protocol string, listen int) XRRelayRule {
		row := XRRelayRule{RelayID: relay.Id, LandingID: landing.Id, ListenPort: listen, TargetPort: 22, Protocol: protocol, Tool: tool, Enabled: true, Status: StatusDeployed}
		if err := db.Create(&row).Error; err != nil {
			t.Fatalf("create rule: %v", err)
		}
		return row
	}
	ruleA := mkRule("iptables", "tcp+udp", 20316)
	ruleB := mkRule("gost", "tcp+udp", 23149)

	fake := &fakeSSHRunner{output: "RULE_REMOVED\n"}
	svc.Deployer.SSH = fake

	if _, err := svc.CancelRule(context.Background(), ruleA.Id); err != nil {
		t.Fatalf("cancel rule A: %v", err)
	}
	if len(fake.scripts) != 1 {
		t.Fatalf("expected 1 SSH call, got %d", len(fake.scripts))
	}
	scriptA := fake.scripts[0]
	tcpSNAT := "iptables -t nat -D POSTROUTING -p tcp -d 96.9.228.8 --dport 22 -j MASQUERADE"
	udpSNAT := "iptables -t nat -D POSTROUTING -p udp -d 96.9.228.8 --dport 22 -j MASQUERADE"
	if strings.Contains(scriptA, tcpSNAT) {
		t.Errorf("cancelling A must keep the TCP SNAT line (B still shares it)\n--- script ---\n%s", scriptA)
	}
	if !strings.Contains(scriptA, udpSNAT) {
		t.Errorf("cancelling A must delete the UDP SNAT line (B is gost, no UDP SNAT)\n--- script ---\n%s", scriptA)
	}

	if _, err := svc.CancelRule(context.Background(), ruleB.Id); err != nil {
		t.Fatalf("cancel rule B: %v", err)
	}
	if len(fake.scripts) != 2 {
		t.Fatalf("expected 2 SSH calls, got %d", len(fake.scripts))
	}
	if !strings.Contains(fake.scripts[1], tcpSNAT) {
		t.Errorf("cancelling B (last sharer) must delete the TCP SNAT line\n--- script ---\n%s", fake.scripts[1])
	}
}

// A rule whose (landing, target port) nobody else uses deletes both
// of its SNAT lines on cancel.
func TestCancelRuleDeletesSNATWhenNoSharer(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	relay := testServerWithCreds(t, db, "zoro", "72.249.207.160", 11809)
	landing := testServerWithCreds(t, db, "greencloud", "96.9.228.8", 22)
	otherLanding := testServerWithCreds(t, db, "bwg", "74.211.97.214", 48222)

	mkRule := func(landingID, listen, target int) XRRelayRule {
		row := XRRelayRule{RelayID: relay.Id, LandingID: landingID, ListenPort: listen, TargetPort: target, Protocol: "tcp+udp", Tool: "iptables", Enabled: true, Status: StatusDeployed}
		if err := db.Create(&row).Error; err != nil {
			t.Fatalf("create rule: %v", err)
		}
		return row
	}
	// A rule to a different landing:port must not count as a sharer.
	_ = mkRule(otherLanding.Id, 25000, 22)
	rule := mkRule(landing.Id, 20316, 22)

	fake := &fakeSSHRunner{output: "RULE_REMOVED\n"}
	svc.Deployer.SSH = fake
	if _, err := svc.CancelRule(context.Background(), rule.Id); err != nil {
		t.Fatalf("cancel rule: %v", err)
	}
	script := fake.scripts[0]
	for _, want := range []string{
		"iptables -t nat -D POSTROUTING -p tcp -d 96.9.228.8 --dport 22 -j MASQUERADE",
		"iptables -t nat -D POSTROUTING -p udp -d 96.9.228.8 --dport 22 -j MASQUERADE",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("cancel script missing %q\n--- script ---\n%s", want, script)
		}
	}
}
