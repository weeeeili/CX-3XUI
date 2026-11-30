package xrpanel

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// SOCKS5 by Xray routing (option A, supersedes the old gost chain
// forwarding): no listener is started on the relay any more. The
// deploy probe ("测试连接" button) still runs from the relay, and
// CancelSocks5 still only removes the leftover gost unit. The
// outbound + routing rule injection itself is tested in
// socks5_egress_test.go.

func socks5ChainRelay() *XRServer {
	return &XRServer{Id: 1, Name: "zoro", Address: "72.249.207.160", SSHPort: 11809}
}

func socks5ChainRow(t *testing.T, socksIP string) *XRSocks5Relay {
	t.Helper()
	enc, err := EncryptSecret("p1")
	if err != nil {
		t.Fatalf("encrypt password: %v", err)
	}
	return &XRSocks5Relay{Id: 7, RelayID: 1, SocksIP: socksIP, SocksPort: 10808, Username: "u1", PasswordEncrypted: enc}
}

// The probe script already prefixes "is reachable but ", so the hint
// must not repeat it — same duplicated "reachable" as the egress
// probe (2026-11-29). Covers both the landing-IP and the direct
// (relay-is-the-landing) wordings.
func TestSocks5ProbeErrorReadsOnce(t *testing.T) {
	for _, ip := range []string{"96.9.228.8", "72.249.207.160"} {
		script := socks5TestScript(socks5ChainRow(t, ip), socks5ChainRelay(), "p1")
		if strings.Contains(script, "is reachable but it is reachable") {
			t.Fatalf("SOCKS5 probe error repeats 'reachable' for %s:\n%s", ip, script)
		}
		if !strings.Contains(script, "is reachable but did not answer a SOCKS5 handshake") {
			t.Fatalf("SOCKS5 probe error must read as one 'reachable' for %s:\n%s", ip, script)
		}
	}
}

func TestSocks5ValidateRequiresLandingIP(t *testing.T) {
	base := &Socks5Input{RelayID: 1, ClientID: 2, InboundID: 3, SocksIP: "96.9.228.8", SocksPort: 10808, Username: "u1", Password: "p1"}
	in := *base
	in.SocksIP = ""
	if err := in.validate(); err == nil || !strings.Contains(err.Error(), "is required") {
		t.Errorf("empty socksIp must fail with 'is required', got: %v", err)
	}
	in = *base
	in.SocksIP = "not-an-ip"
	if err := in.validate(); err == nil || !strings.Contains(err.Error(), "not a valid IP") {
		t.Errorf("bad socksIp must fail with 'not a valid IP', got: %v", err)
	}
	in = *base
	if err := in.validate(); err != nil {
		t.Errorf("valid socksIp must pass validate(): %v", err)
	}
	if err := in.validateTestTarget(); err != nil {
		t.Errorf("valid input must pass validateTestTarget(): %v", err)
	}
	in = *base
	in.RelayID = 0
	if err := in.validateTestTarget(); err == nil || !strings.Contains(err.Error(), "relayId is required") {
		t.Errorf("missing relay must fail validateTestTarget(), got: %v", err)
	}
}

func TestSocks5CancelOnlyTouchesRelay(t *testing.T) {
	fake := &fakeSSHRunner{}
	d := &Deployer{SSH: fake}
	row := socks5ChainRow(t, "96.9.228.8")
	if _, err := d.CancelSocks5(context.Background(), row, socks5ChainRelay()); err != nil {
		t.Fatalf("CancelSocks5: %v", err)
	}
	if len(fake.scripts) != 1 {
		t.Fatalf("cancel must make exactly 1 SSH call (relay only), got %d", len(fake.scripts))
	}
	script := fake.scripts[0]
	for _, want := range []string{"socks5-7.service", "SOCKS5_REMOVED"} {
		if !strings.Contains(script, want) {
			t.Errorf("cancel script missing %q", want)
		}
	}
	if strings.Contains(script, "96.9.228.8") {
		t.Errorf("cancel script must never mention the landing IP (landing is never touched)")
	}
}

func TestServiceTestSocks5ReturnsLatency(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	relay := testServerWithCreds(t, db, "zoro", "72.249.207.160", 11809)
	svc.Deployer.SSH = &fakeSSHRunner{output: "SOCKS5_TCP_OK latency_ms=42\nSOCKS5_HANDSHAKE_OK\nSOCKS5_TEST_OK latency_ms=42\n"}
	res, err := svc.TestSocks5(context.Background(), &Socks5Input{
		RelayID: relay.Id, SocksIP: "96.9.228.8", SocksPort: 10808, Username: "u1", Password: "p1",
	})
	if err != nil {
		t.Fatalf("TestSocks5: %v", err)
	}
	if !res.Reachable || res.LatencyMs != 42 || !res.Handshake {
		t.Fatalf("result = %+v, want reachable with latency 42 and handshake true", res)
	}
}

func TestServiceTestSocks5UnreachableFailsClearly(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	relay := testServerWithCreds(t, db, "zoro", "72.249.207.160", 11809)
	svc.Deployer.SSH = &fakeSSHRunner{
		output: "ERROR: landing SOCKS5 96.9.228.8:10808 is not reachable from the relay — the SOCKS5 on the landing machine is not running, or the landing IP/port is wrong; fix it and deploy again\n",
		err:    errors.New("ssh exec failed"),
	}
	_, err := svc.TestSocks5(context.Background(), &Socks5Input{
		RelayID: relay.Id, SocksIP: "96.9.228.8", SocksPort: 10808, Username: "u1", Password: "p1",
	})
	if err == nil || !strings.Contains(err.Error(), "not reachable") {
		t.Fatalf("unreachable target must fail with 'not reachable', got: %v", err)
	}
}

func TestServiceTestSocks5TCPOnlyWithoutHandshake(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	relay := testServerWithCreds(t, db, "zoro", "72.249.207.160", 11809)
	// No SOCKS5_HANDSHAKE_OK: relay has no python3, TCP still verified.
	svc.Deployer.SSH = &fakeSSHRunner{output: "SOCKS5_TCP_OK latency_ms=7\nSOCKS5_TEST_OK latency_ms=7\n"}
	res, err := svc.TestSocks5(context.Background(), &Socks5Input{
		RelayID: relay.Id, SocksIP: "96.9.228.8", SocksPort: 10808, Username: "u1", Password: "p1",
	})
	if err != nil {
		t.Fatalf("TestSocks5: %v", err)
	}
	if !res.Reachable || res.LatencyMs != 7 || res.Handshake {
		t.Fatalf("result = %+v, want reachable with latency 7 and handshake false", res)
	}
	if !strings.Contains(res.Message, "handshake not verified") {
		t.Fatalf("message must say the handshake was not verified, got: %q", res.Message)
	}
}
