// Package xrpanel — certificate readiness guard (cert_guard.go).
//
// Scope correction (2026-11-27): 3x-ui ALREADY implements the shared panel
// certificate — the panel binds one domain, issues one certificate, and all
// nodes reuse it. Nothing about issuance, renewal, storage or sync is
// reimplemented here; the previous cert.go (CertManager / EnsureCert /
// SyncCertToServer) was deleted for exactly that reason.
//
// This file does the ONE thing that was missing: when the shared panel
// certificate is not ready, creating a TLS or Hysteria2 node is blocked
// with an explicit error instead of emitting a link that looks usable and
// fails at handshake time. The caller passes the certificate paths it
// already obtains from 3x-ui's own SettingService (GetCertFile/GetKeyFile);
// this package never reads panel settings itself.
package xrpanel

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
)

// ErrCertNotReady is returned when a TLS/Hysteria2 node is requested but the
// shared panel certificate is not issued yet.
var ErrCertNotReady = errors.New("xrpanel: panel certificate not ready — bind the panel domain and issue the certificate first; no usable link can be generated")

// CertPairReady reports whether certFile/keyFile exist and load as a valid
// pair. It does not issue, renew or move anything.
func CertPairReady(certFile, keyFile string) error {
	if certFile == "" || keyFile == "" {
		return fmt.Errorf("%w: certificate path is not configured in panel settings", ErrCertNotReady)
	}
	if _, err := os.Stat(certFile); err != nil {
		return fmt.Errorf("%w: certificate file %s missing: %v", ErrCertNotReady, certFile, err)
	}
	if _, err := os.Stat(keyFile); err != nil {
		return fmt.Errorf("%w: key file %s missing: %v", ErrCertNotReady, keyFile, err)
	}
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		return fmt.Errorf("%w: certificate/key do not load as a pair: %v", ErrCertNotReady, err)
	}
	return nil
}

// RequireCertForPreset blocks TLS / Hysteria2 preset creation while the
// shared panel certificate is not ready. Non-TLS presets (Reality, SS2022)
// pass untouched. certFile/keyFile come from 3x-ui's SettingService.
func RequireCertForPreset(presetID, certFile, keyFile string) error {
	p, err := GetPreset(presetID)
	if err != nil {
		return err
	}
	if !p.NeedsPanelCert {
		return nil
	}
	if err := CertPairReady(certFile, keyFile); err != nil {
		return fmt.Errorf("xrpanel: preset %s needs the shared panel certificate: %w", presetID, err)
	}
	return nil
}
