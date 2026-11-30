package xrpanel

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// --- One-click server setup: BBR+fq / Xray+sing-box ---

func TestBuildBBRScriptIsIdempotentAndVerifies(t *testing.T) {
	s := buildBBRScript()
	for _, want := range []string{
		"net.core.default_qdisc=fq",
		"net.ipv4.tcp_congestion_control=bbr",
		"sysctl -w net.ipv4.tcp_congestion_control=bbr",
		"XR_BBR_ALREADY",
		"XR_BBR_CC=",
		"XR_BBR_QDISC=",
		"tcp_available_congestion_control",
		"modprobe tcp_bbr",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("BBR script must contain %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "reboot") {
		t.Fatalf("BBR script must never reboot the server:\n%s", s)
	}
}

func TestParseBBRStatus(t *testing.T) {
	cc, q, already := parseBBRStatus("XR_BBR_START\nXR_BBR_ALREADY\nXR_BBR_CC=bbr\nXR_BBR_QDISC=fq\n")
	if cc != "bbr" || q != "fq" || !already {
		t.Fatalf("already case: cc=%q qdisc=%q already=%v", cc, q, already)
	}
	cc, q, already = parseBBRStatus("XR_BBR_CC=cubic\nXR_BBR_QDISC=fq\n")
	if cc != "cubic" || already {
		t.Fatalf("cubic case: cc=%q already=%v", cc, already)
	}
}

func TestEnableBBRAlreadyEnabled(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	target := testServerWithCreds(t, db, "newbox", "10.0.0.9", 22)
	svc.Deployer.SSH = &fakeSSHRunner{output: "XR_BBR_START\nXR_BBR_ALREADY\nXR_BBR_CC=bbr\nXR_BBR_QDISC=fq\n"}
	res, err := svc.EnableBBR(context.Background(), target.Id)
	if err != nil {
		t.Fatalf("already-bbr must be success: %v", err)
	}
	if !res.AlreadyEnabled || res.BBR != "bbr" || res.Qdisc != "fq" {
		t.Fatalf("result = %+v, want AlreadyEnabled + bbr/fq", res)
	}
	row, _ := svc.GetServer(target.Id)
	if row.SetupStatus != "bbr-already" {
		t.Fatalf("stored setupStatus = %q, want bbr-already", row.SetupStatus)
	}
	if !strings.Contains(row.SetupLog, "XR_BBR_CC=bbr") {
		t.Fatalf("stored setup log must keep the remote output, got %q", row.SetupLog)
	}
}

func TestEnableBBRFailsWhenKernelStillCubic(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	target := testServerWithCreds(t, db, "newbox", "10.0.0.9", 22)
	svc.Deployer.SSH = &fakeSSHRunner{output: "XR_BBR_CC=cubic\nXR_BBR_QDISC=fq\nXR_BBR_FAILED sysctl still reports cubic\n"}
	if _, err := svc.EnableBBR(context.Background(), target.Id); err == nil || !strings.Contains(err.Error(), "cubic") {
		t.Fatalf("still-cubic must fail naming cubic, got: %v", err)
	}
	row, _ := svc.GetServer(target.Id)
	if row.SetupStatus != "bbr-failed" {
		t.Fatalf("stored setupStatus = %q, want bbr-failed", row.SetupStatus)
	}
}

func TestEnableBBRRequiresCredential(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	row := XRServer{Name: "nocred", Address: "10.0.0.10", SSHPort: 22, AuthType: "password"}
	db.Create(&row)
	svc.Deployer.SSH = &fakeSSHRunner{output: "XR_BBR_CC=bbr\n"}
	if _, err := svc.EnableBBR(context.Background(), row.Id); err == nil || !strings.Contains(err.Error(), "no SSH credential") {
		t.Fatalf("server without credential must fail clearly, got: %v", err)
	}
}

func TestBuildInstallCoresScript(t *testing.T) {
	s := buildInstallCoresScript()
	for _, want := range []string{
		// Xray pinned to the panel's own version.
		"https://github.com/XTLS/Xray-core/releases/download/v26.10.31/Xray-linux-${XARCH}.zip",
		"v26.10.31",
		// sing-box from the official SagerNet releases, latest resolved
		// at install time with a pinned fallback.
		"https://github.com/SagerNet/sing-box/releases/download/v${SB_TAG}/sing-box-${SB_TAG}-linux-${SARCH}.tar.gz",
		"api.github.com/repos/SagerNet/sing-box/releases/latest",
		"1.11.14",
		// Install layout the remote deployer looks for first.
		"/usr/local/x-ui/bin/xray-linux-amd64",
		"/usr/local/x-ui/bin/sing-box-linux-amd64",
		"/usr/local/bin/xray",
		"/usr/local/bin/sing-box",
		// Arch handling + idempotent skip + verification.
		"x86_64|amd64",
		"aarch64|arm64",
		"XR_XRAY_SKIP",
		"XR_SINGBOX_SKIP",
		"XR_XRAY_VERSION=",
		"XR_SINGBOX_VERSION=",
		"XR_STEP_FAILED",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("install-cores script must contain %q:\n%s", want, s)
		}
	}
	for _, notWant := range []string{"install.sh", "3x-ui", "x-ui install", "systemctl enable x-ui"} {
		if strings.Contains(s, notWant) {
			t.Fatalf("install-cores script must not install 3x-ui/panel (found %q):\n%s", notWant, s)
		}
	}
}

func TestParseCoreVersions(t *testing.T) {
	x, s := parseCoreVersions("XR_SINGBOX_TAG=1.11.14\nXR_XRAY_VERSION=26.10.31\nXR_SINGBOX_VERSION=1.11.14\nXR_CORES_OK\n")
	if x != "26.10.31" || s != "1.11.14" {
		t.Fatalf("versions = %q / %q, want 26.10.31 / 1.11.14", x, s)
	}
	if x, s := parseCoreVersions("XR_XRAY_VERSION=26.10.31\n"); x != "26.10.31" || s != "" {
		t.Fatalf("partial parse = %q / %q", x, s)
	}
}

func TestInstallCoresSuccessReportsRealVersions(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	target := testServerWithCreds(t, db, "newbox", "10.0.0.9", 22)
	svc.Deployer.SSH = &fakeSSHRunner{output: "XR_CORES_START\nXR_STEP=xray\nXR_STEP=sing-box\nXR_SINGBOX_TAG=1.11.14\nXR_XRAY_VERSION=26.10.31\nXR_SINGBOX_VERSION=1.11.14\nXR_CORES_OK\n"}
	res, err := svc.InstallCores(context.Background(), target.Id)
	if err != nil {
		t.Fatalf("InstallCores: %v", err)
	}
	if res.XrayVersion != "26.10.31" || res.SingBoxVersion != "1.11.14" {
		t.Fatalf("result = %+v, want xray 26.10.31 / sing-box 1.11.14", res)
	}
	row, _ := svc.GetServer(target.Id)
	if row.SetupStatus != "cores-ok" {
		t.Fatalf("stored setupStatus = %q, want cores-ok", row.SetupStatus)
	}
}

func TestInstallCoresPartialInstallIsNotSuccess(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	target := testServerWithCreds(t, db, "newbox", "10.0.0.9", 22)
	// sing-box download failed mid-script: only xray verifies.
	svc.Deployer.SSH = &fakeSSHRunner{output: "XR_STEP_FAILED download sing-box v1.11.14\nXR_XRAY_VERSION=26.10.31\nXR_SINGBOX_VERSION=\n"}
	if _, err := svc.InstallCores(context.Background(), target.Id); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("partial install must fail as incomplete, got: %v", err)
	}
	row, _ := svc.GetServer(target.Id)
	if row.SetupStatus != "cores-failed" {
		t.Fatalf("stored setupStatus = %q, want cores-failed", row.SetupStatus)
	}
}

func TestInstallCoresSSHFailureNamesStep(t *testing.T) {
	db := testServiceDB(t)
	svc := NewService(db)
	target := testServerWithCreds(t, db, "newbox", "10.0.0.9", 22)
	svc.Deployer.SSH = &fakeSSHRunner{output: "XR_STEP_FAILED download Xray v26.10.31\n", err: errors.New("ssh exec failed")}
	if _, err := svc.InstallCores(context.Background(), target.Id); err == nil || !strings.Contains(err.Error(), "download Xray") {
		t.Fatalf("SSH failure must carry the failing step, got: %v", err)
	}
}
