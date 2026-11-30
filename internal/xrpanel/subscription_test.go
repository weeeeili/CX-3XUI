package xrpanel

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestReplaceSubscriptionAddressVless(t *testing.T) {
	link := "vless://258b5a10-a4cd-4799-8995-b4347cabba8f@zroo.ccwu.cc:33377?encryption=none&security=tls#us2-clone"
	got := ReplaceSubscriptionAddress(link, "72.249.207.160")
	if !strings.Contains(got, "@72.249.207.160:33377") {
		t.Fatalf("vless rewrite = %q, want relay address with original port 33377", got)
	}
	if !strings.Contains(got, "encryption=none") || !strings.HasSuffix(got, "#us2-clone") {
		t.Fatalf("vless rewrite dropped params/fragment: %q", got)
	}
}

func TestReplaceSubscriptionAddressTrojanAndHysteria2(t *testing.T) {
	for _, link := range []string{
		"trojan://pass@w07.ccwu.cc:59596?security=tls#HK-2",
		"hysteria2://pass@w07.ccwu.cc:59596#HK-2",
	} {
		got := ReplaceSubscriptionAddress(link, "72.249.207.160")
		if !strings.Contains(got, "@72.249.207.160:59596") {
			t.Fatalf("rewrite of %q = %q, want relay address with port 59596", link, got)
		}
	}
}

func TestReplaceSubscriptionAddressVmess(t *testing.T) {
	payload := map[string]any{"v": "2", "ps": "node", "add": "w07.ccwu.cc", "port": "59596", "id": "d1ec41fd-2d6a-402c-965f-545414215995"}
	raw, _ := json.Marshal(payload)
	link := "vmess://" + base64.RawURLEncoding.EncodeToString(raw)
	got := ReplaceSubscriptionAddress(link, "72.249.207.160")
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(got, "vmess://"))
	if err != nil {
		t.Fatalf("rewritten vmess link does not decode: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(decoded, &out); err != nil {
		t.Fatalf("rewritten vmess payload is not JSON: %v", err)
	}
	if out["add"] != "72.249.207.160" {
		t.Fatalf("vmess add = %v, want 72.249.207.160", out["add"])
	}
	if out["port"] != "59596" {
		t.Fatalf("vmess port changed: %v", out["port"])
	}
}

func TestReplaceSubscriptionAddressLeavesBadLinksAlone(t *testing.T) {
	for _, link := range []string{
		"",
		"not-a-link",
		"unknown://user@host.example.com:1234",
		"vmess://!!!not-base64!!!",
	} {
		if got := ReplaceSubscriptionAddress(link, "72.249.207.160"); got != link {
			t.Fatalf("bad link %q was rewritten to %q, want unchanged", link, got)
		}
	}
	if got := ReplaceSubscriptionAddress("vless://id@host:443", ""); got != "vless://id@host:443" {
		t.Fatalf("empty new address rewrote link to %q", got)
	}
}

func TestReplaceSubscriptionAddresses(t *testing.T) {
	links := []string{
		"vless://id@w07.ccwu.cc:59596#HK-2",
		"trojan://pass@w07.ccwu.cc:59596#HK-2",
	}
	got := ReplaceSubscriptionAddresses(links, "72.249.207.160")
	for _, l := range got {
		if !strings.Contains(l, "72.249.207.160:59596") {
			t.Fatalf("batch rewrite = %q, want relay address", l)
		}
	}
}
