//go:build !windows

package xray

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Regression test for the fresh-install startup failure: on a fresh panel
// start, Xray exited with code 23 ("failed to open geoip.dat") because the
// process start path never set XRAY_LOCATION_ASSET, while the default
// generated config has a geoip:private routing rule. Start() must point the
// core at the bin folder before launching it, so the child inherits the
// variable. Uses a fake core script that records its environment instead of
// the real binary.
func TestStartSetsXrayAssetLocation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture is Unix-only")
	}
	initProcessTestLogger(t)

	// Start from a clean slate: no asset variable may leak in from the
	// environment running the tests.
	t.Setenv("XRAY_LOCATION_ASSET", "")
	t.Setenv("xray.location.asset", "")

	dir := t.TempDir()
	t.Chdir(dir)
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}

	probe := filepath.Join(dir, "asset-probe")
	script := "#!/bin/sh\n" +
		"trap \"exit 0\" TERM\n" +
		"if [ \"$1\" = \"-version\" ]; then echo \"Xray 26.10.31\"; exit 0; fi\n" +
		"printf '%s' \"${XRAY_LOCATION_ASSET:-}\" > \"" + probe + "\"\n" +
		"sleep 30\n"
	corePath := filepath.Join(binDir, GetBinaryName())
	if err := os.WriteFile(corePath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	p := newProcess(&Config{})
	t.Cleanup(func() {
		if p.IsRunning() {
			_ = p.Stop()
		}
	})
	if err := p.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !p.IsRunning() {
		t.Fatal("process not running after Start")
	}

	deadline := time.Now().Add(5 * time.Second)
	var got string
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(probe)
		if err == nil && len(data) > 0 {
			got = string(data)
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got == "" {
		t.Fatal("fake core never recorded XRAY_LOCATION_ASSET")
	}
	if got != binDir {
		t.Fatalf("XRAY_LOCATION_ASSET = %q, want %q", got, binDir)
	}
}
