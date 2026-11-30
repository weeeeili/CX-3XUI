package xrpanel

import (
	"encoding/base64"
	"testing"
)

func TestParseReservedPorts(t *testing.T) {
	got := ParseReservedPorts("3500, 51820,3500, abc, 0, 70000, 22")
	want := []int{22, 3500, 51820}
	if len(got) != len(want) {
		t.Fatalf("ParseReservedPorts = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ParseReservedPorts = %v, want %v", got, want)
		}
	}
	if got := ParseReservedPorts(""); len(got) != 0 {
		t.Fatalf("empty input = %v, want empty", got)
	}
}

func TestFormatReservedPorts(t *testing.T) {
	if got := FormatReservedPorts([]int{3500, 51820}); got != "3500,51820" {
		t.Fatalf("FormatReservedPorts = %q, want %q", got, "3500,51820")
	}
}

func TestBuildAvoidSetAndIsPortFree(t *testing.T) {
	avoid := BuildAvoidSet([]int{32865}, []int{3500}, 11809, 51820)
	// Panel port is always avoided, even when not listed.
	if IsPortFree(3500, avoid) {
		t.Fatal("panel port 3500 must not be free")
	}
	if IsPortFree(32865, avoid) {
		t.Fatal("used rule port 32865 must not be free")
	}
	if IsPortFree(11809, avoid) {
		t.Fatal("SSH port 11809 must not be free")
	}
	if IsPortFree(51820, avoid) {
		t.Fatal("WireGuard port 51820 must not be free")
	}
	if IsPortFree(19999, avoid) {
		t.Fatal("port below range must not be free")
	}
	if IsPortFree(40000, avoid) {
		t.Fatal("port above range must not be free")
	}
	if !IsPortFree(25000, avoid) {
		t.Fatal("port 25000 should be free")
	}
}

func TestPickRandomPortAvoids(t *testing.T) {
	avoid := BuildAvoidSet([]int{20000, 20001}, []int{3500}, 11809, 51820)
	for i := 0; i < 50; i++ {
		p := PickRandomPort(avoid)
		if p == 0 {
			t.Fatal("PickRandomPort returned 0 with a nearly-empty avoid set")
		}
		if !IsPortFree(p, avoid) {
			t.Fatalf("PickRandomPort returned %d, which is not free", p)
		}
	}
}

func TestReservedPortsFor(t *testing.T) {
	srv := &XRServer{SSHPort: 11809, ReservedPorts: "3500, 8443"}
	got := ReservedPortsFor(srv, 51820)
	// 2096 (subscription port) is auto-reserved like the panel port.
	want := []int{2096, 3500, 8443, 11809, 51820}
	if len(got) != len(want) {
		t.Fatalf("ReservedPortsFor = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ReservedPortsFor = %v, want %v", got, want)
		}
	}
}

func TestRemoveReservedPort(t *testing.T) {
	if got := RemoveReservedPort("3500,8443,27150", 8443); got != "3500,27150" {
		t.Fatalf("RemoveReservedPort = %q, want %q", got, "3500,27150")
	}
	// Removing the only port leaves an empty list, not a stray comma.
	if got := RemoveReservedPort("27150", 27150); got != "" {
		t.Fatalf("RemoveReservedPort single = %q, want empty", got)
	}
	// Removing a port that is not listed leaves the input unchanged.
	if got := RemoveReservedPort("3500,27150", 8443); got != "3500,27150" {
		t.Fatalf("RemoveReservedPort absent = %q, want %q", got, "3500,27150")
	}
	if got := RemoveReservedPort("", 27150); got != "" {
		t.Fatalf("RemoveReservedPort empty = %q, want empty", got)
	}
	if got := RemoveReservedPort("3500,27150", 0); got != "3500,27150" {
		t.Fatalf("RemoveReservedPort must reject out-of-range ports: %q", got)
	}
	// Round trip with AddReservedPort: add then remove restores the list.
	if got := RemoveReservedPort(AddReservedPort("3500", 27150), 27150); got != "3500" {
		t.Fatalf("add/remove round trip = %q, want %q", got, "3500")
	}
}

func TestAddReservedPortAndIsSystemReservedPort(t *testing.T) {
	if got := AddReservedPort("3500,8443", 27150); got != "3500,8443,27150" {
		t.Fatalf("AddReservedPort = %q, want %q", got, "3500,8443,27150")
	}
	if got := AddReservedPort("3500,27150", 27150); got != "3500,27150" {
		t.Fatalf("AddReservedPort must dedupe: %q", got)
	}
	if got := AddReservedPort("", 0); got != "" {
		t.Fatalf("AddReservedPort must reject out-of-range ports: %q", got)
	}
	srv := &XRServer{SSHPort: 11809, ReservedPorts: "27150"}
	for _, p := range []int{PanelPort, DefaultSubPort, 11809, 51820} {
		if !IsSystemReservedPort(srv, p, 51820) {
			t.Fatalf("port %d must be system-reserved", p)
		}
	}
	// An inbound port that is only in the configured reserved list is
	// NOT system-reserved: it belongs on the DNAT skip list, and the
	// inbound itself must be deployable on it.
	if IsSystemReservedPort(srv, 27150, 51820) {
		t.Fatal("auto-reserved inbound port 27150 must not be system-reserved")
	}
	if IsSystemReservedPort(srv, 25000, 51820) {
		t.Fatal("free port 25000 must not be system-reserved")
	}
}

func TestEncryptSecretRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	t.Setenv("XUI_XRPANEL_CRED_KEY", base64.StdEncoding.EncodeToString(key))
	// The key file fallback must not be consulted once the env key is set.
	t.Setenv("XUI_XRPANEL_CRED_KEY_FILE", t.TempDir()+"/no-such-key")

	enc, err := EncryptSecret("s3cr3t-password")
	if err != nil {
		t.Fatalf("EncryptSecret: %v", err)
	}
	if enc == "" || enc == "s3cr3t-password" {
		t.Fatalf("EncryptSecret did not encrypt: %q", enc)
	}
	dec, err := DecryptSecret(enc)
	if err != nil {
		t.Fatalf("DecryptSecret: %v", err)
	}
	if dec != "s3cr3t-password" {
		t.Fatalf("round trip = %q, want %q", dec, "s3cr3t-password")
	}
	if enc2, _ := EncryptSecret("s3cr3t-password"); enc == enc2 {
		t.Fatal("two encryptions of the same value must differ (random nonce)")
	}
	if got, _ := EncryptSecret(""); got != "" {
		t.Fatalf("empty plaintext must stay empty, got %q", got)
	}
	if got, _ := DecryptSecret(""); got != "" {
		t.Fatalf("empty ciphertext must stay empty, got %q", got)
	}
}
