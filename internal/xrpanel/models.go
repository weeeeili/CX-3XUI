// Package xrpanel implements the XRPanel relay module for the 3x-ui fork:
// management of relay/landing servers, whole-server WireGuard bindings,
// single-port relay rules, SOCKS5 relays and Nginx reverse proxies.
//
// The package is deliberately self-contained: it only depends on GORM, Gin
// and the panel's session/middleware helpers. It never imports the database
// package (internal/database imports this package for AutoMigrate, so an
// import back would be a cycle); callers pass a *gorm.DB in.
//
// Credential rule: password / private-key material is stored AES-256-GCM
// encrypted (see crypto.go) and is NEVER returned by any API. List and get
// responses only report whether a credential is configured.
package xrpanel

import "fmt"

// Deploy statuses shared by bindings, rules, SOCKS5 relays and proxies.
const (
	// StatusPending is the initial state: configured but never deployed,
	// or reverted to pending after a config change / cancel.
	StatusPending = "pending"
	// StatusDeployed means the last deploy succeeded and the remote
	// service is (believed) running.
	StatusDeployed = "deployed"
	// StatusFailed means the last deploy attempt failed; Log holds the
	// full output for diagnosis.
	StatusFailed = "failed"
	// StatusDisabled is used by single-port rules whose Enabled flag is
	// off; a disabled rule must be enabled before it can be deployed.
	StatusDisabled = "disabled"
	// StatusMigrated is used by a remote-inbound row whose inbound was
	// moved back to the panel host (centralized-Xray migration): the
	// row is kept as the rollback record (target server, old status,
	// log) while the old remote unit stays up on the target until the
	// operator verifies the migrated node and runs the cleanup step.
	// A migrated row is NOT deployed: it is excluded from the deployed
	// queries (reserved-port sync, stale-unit tracking) and the
	// deploy endpoint refuses it — roll it back first.
	StatusMigrated = "migrated"
)

// Binding modes for XRRelayBinding.Mode. A binding is either a
// whole-server relay (the original mode: every port on the relay is
// DNATed to the landing except the reserved ports, and the landing's
// return traffic goes back through the relay) or a pure tunnel (only
// the WireGuard link itself: no DNAT, no MASQUERADE, no landing
// policy routing). Pure tunnel is what the centralized-Xray layout
// needs: the panel host's own Xray serves every inbound, and the
// landing is only an egress (a gost SOCKS5 behind the tunnel). DNAT
// must never run in tunnel mode — PREROUTING would steal the local
// inbounds' traffic and send it to the landing.
const (
	// BindingModeWhole is the original whole-server relay mode.
	BindingModeWhole = "whole"
	// BindingModeTunnel is the pure-tunnel mode (tunnel only).
	BindingModeTunnel = "tunnel"
)

// PanelPort is the 3x-ui panel port. Whole-server DNAT must never forward
// it to the landing server, otherwise the relay's own panel becomes
// unreachable (it would show the landing's panel instead).
const PanelPort = 3500

// DefaultWireGuardPort is the UDP port the whole-server tunnel listens on.
const DefaultWireGuardPort = 51820

// DefaultTunnelSubnet is the /24 pool the per-binding /30 tunnels
// are carved from (see tunnel.go). Relay takes .1, landing takes .2
// of the binding's own /30 — index 0 owns 10.99.0.0/30.
const DefaultTunnelSubnet = "10.99.0.0/24"

// TunnelRelayIP / TunnelLandingIP / WireGuardInterface are the
// legacy index-0 tunnel addresses and interface name (see
// TunnelParamsForIndex): the greencloud binding keeps exactly these,
// so its deployed tunnel survives the multi-egress change without a
// redeploy. New code must NOT use them for per-binding addressing —
// resolve the binding's TunnelParams instead.
const (
	TunnelRelayIP   = "10.99.0.1"
	TunnelLandingIP = "10.99.0.2"
)

// WireGuardInterface is the legacy index-0 wg interface name
// (xrpanel0). Per-binding interfaces are xrpanel<i> (see tunnel.go).
const WireGuardInterface = "xrpanel0"

// XRServer is one physical machine that can act as a relay (entry) or a
// landing (exit) server.
type XRServer struct {
	Id       int    `json:"id" gorm:"primaryKey;autoIncrement"`
	Name     string `json:"name" gorm:"uniqueIndex;not null"`
	Address  string `json:"address" gorm:"not null"` // IP or domain
	SSHPort  int    `json:"sshPort" gorm:"default:22"`
	Username string `json:"username" gorm:"default:root"`
	// AuthType is "password" or "key".
	AuthType string `json:"authType" gorm:"default:password"`
	// Encrypted at rest (AES-256-GCM, see crypto.go). Never serialized.
	PasswordEncrypted   string `json:"-" gorm:"column:password_encrypted"`
	PrivateKeyEncrypted string `json:"-" gorm:"column:private_key_encrypted"`
	// ReservedPorts is a comma-separated list of ports the whole-server
	// DNAT must leave alone on this server (its SSH port, WireGuard port
	// and panel port are always reserved automatically).
	ReservedPorts string `json:"reservedPorts" gorm:"column:reserved_ports;default:''"`
	Remark        string `json:"remark"`
	// SetupStatus / SetupLog record the last one-click server setup
	// ("一键开启 BBR+fq" / "一键安装 Xray+sing-box"): a short status tag
	// ("bbr-ok", "bbr-already", "bbr-failed", "cores-ok", "cores-failed")
	// plus the full remote output, so the Servers page can show the
	// result after a refresh without re-running anything.
	SetupStatus string `json:"setupStatus" gorm:"default:''"`
	SetupLog    string `json:"setupLog" gorm:"type:text"`
	CreatedAt   int64  `json:"createdAt" gorm:"autoCreateTime:milli"`
	UpdatedAt   int64  `json:"updatedAt" gorm:"autoUpdateTime:milli"`
}

// TableName keeps relay tables apart from the stock 3x-ui tables.
func (XRServer) TableName() string { return "xr_servers" }

// XRServerView is the API shape of a server: credentials are reduced to
// configured/not-configured flags, never values.
type XRServerView struct {
	XRServer
	PasswordConfigured   bool `json:"passwordConfigured"`
	PrivateKeyConfigured bool `json:"privateKeyConfigured"`
}

// ToView strips credential material from a server row.
func (s *XRServer) ToView() XRServerView {
	return XRServerView{
		XRServer:             *s,
		PasswordConfigured:   s.PasswordEncrypted != "",
		PrivateKeyConfigured: s.PrivateKeyEncrypted != "",
	}
}

// AuthConfigured reports whether the credential required by AuthType is set.
func (s *XRServer) AuthConfigured() bool {
	if s.AuthType == "key" {
		return s.PrivateKeyEncrypted != ""
	}
	return s.PasswordEncrypted != ""
}

// XRRelayBinding is a whole-server relay: every port on the relay is DNATed
// to the landing through a WireGuard tunnel, except the reserved ports.
// Traffic flow: user -> relay:original-port -> tunnel -> landing -> internet;
// return: internet -> landing -> tunnel -> relay -> user. The landing never
// changes its default route; it only adds return policy routing (table 200).
//
// Mode selects the shape: "whole" is the DNAT relay above; "tunnel" is a
// pure tunnel (WireGuard only, no DNAT, no MASQUERADE, no landing policy
// routing) for the centralized-Xray layout, where the panel host's Xray
// serves every inbound and the landing is only an egress.
type XRRelayBinding struct {
	Id        int `json:"id" gorm:"primaryKey;autoIncrement"`
	RelayID   int `json:"relayId" gorm:"index;not null"`
	LandingID int `json:"landingId" gorm:"index;not null"`
	WGPort    int `json:"wgPort" gorm:"default:51820"`
	// TunnelSubnet is this binding's /30 (e.g. "10.99.0.0/30"),
	// derived from TunnelIndex — it is not user-editable any more:
	// older rows stored the whole /24 here, which the deploy scripts
	// never used. The service rewrites it from the index on
	// backfill/create/update.
	TunnelSubnet string `json:"tunnelSubnet" gorm:"default:'10.99.0.0/24'"`
	// TunnelIndex is this binding's slot in the tunnel pool (see
	// tunnel.go): index i owns subnet 10.99.0.(4i)/30, interface
	// xrpanel<i>, relay 10.99.0.(4i+1), landing 10.99.0.(4i+2).
	// Nil means "not assigned yet" (rows created before this column
	// existed): the service backfills it in ID order on first use,
	// so the earliest binding gets 0 and keeps the legacy
	// xrpanel0 / 10.99.0.1 / 10.99.0.2 addressing. A deleted
	// binding's index may be reused by a later binding (smallest
	// free) — deleting requires cancel first, which removes the
	// tunnel config and keys from both servers.
	TunnelIndex *int `json:"tunnelIndex" gorm:"column:tunnel_index"`
	// TunnelInterface / TunnelRelayIP / TunnelLandingIP are derived
	// from TunnelIndex and serialized in API responses so the panel
	// can show the binding's tunnel. gorm:"-" — never stored.
	TunnelInterface string `json:"tunnelInterface" gorm:"-"`
	TunnelRelayIP   string `json:"tunnelRelayIp" gorm:"-"`
	TunnelLandingIP string `json:"tunnelLandingIp" gorm:"-"`
	// Mode is "whole" (default) or "tunnel" (see BindingModeWhole /
	// BindingModeTunnel). A blank mode stored before the column
	// existed reads as whole.
	Mode       string `json:"mode" gorm:"default:'whole'"`
	Status     string `json:"status" gorm:"default:pending"`
	DeployedAt int64  `json:"deployedAt" gorm:"default:0"`
	Log        string `json:"log" gorm:"type:text"`
	// WireGuard key material. Public keys are not secrets; private keys
	// are stored encrypted (json:"-") and only ever sent to the server
	// that owns them, over the SSH session.
	RelayPublicKey             string `json:"relayPublicKey"`
	RelayPrivateKeyEncrypted   string `json:"-" gorm:"column:relay_private_key_encrypted"`
	LandingPublicKey           string `json:"landingPublicKey"`
	LandingPrivateKeyEncrypted string `json:"-" gorm:"column:landing_private_key_encrypted"`
	CreatedAt                  int64  `json:"createdAt" gorm:"autoCreateTime:milli"`
	UpdatedAt                  int64  `json:"updatedAt" gorm:"autoUpdateTime:milli"`
}

func (XRRelayBinding) TableName() string { return "xr_relay_bindings" }

// XRRelayRule is a single-port relay: relay:ListenPort -> landing:TargetPort.
type XRRelayRule struct {
	Id         int `json:"id" gorm:"primaryKey;autoIncrement"`
	RelayID    int `json:"relayId" gorm:"index;not null"`
	LandingID  int `json:"landingId" gorm:"index;not null"`
	ListenPort int `json:"listenPort" gorm:"not null"`
	TargetPort int `json:"targetPort" gorm:"not null"`
	// Protocol is "tcp", "udp" or "tcp+udp".
	Protocol string `json:"protocol" gorm:"default:'tcp+udp'"`
	// Tool is "gost", "realm", "socat" or "iptables".
	Tool       string `json:"tool" gorm:"default:gost"`
	Enabled    bool   `json:"enabled" gorm:"default:true"`
	Status     string `json:"status" gorm:"default:pending"`
	DeployedAt int64  `json:"deployedAt" gorm:"default:0"`
	Log        string `json:"log" gorm:"type:text"`
	CreatedAt  int64  `json:"createdAt" gorm:"autoCreateTime:milli"`
	UpdatedAt  int64  `json:"updatedAt" gorm:"autoUpdateTime:milli"`
}

func (XRRelayRule) TableName() string { return "xr_relay_rules" }

// XRSocks5Relay is a SOCKS5 entry point on the relay server. The relay
// gost instance chains to a SOCKS5 server on the landing IP, so the path
// is: user -> relay:socksPort (gost socks5, authenticated) -> -F ->
// socks5://user:pass@SocksIP:socksPort -> internet, and the exit IP is
// the landing IP. SocksIP is the landing IP (exit IP), typed in by hand
// — it is NOT resolved against the xr_servers table and the panel never
// SSHes to the landing machine: the SOCKS5 on the landing machine must
// already be running, which the deploy verifies by probing
// SocksIP:socksPort from the relay first. If SocksIP is the relay's own
// IP, no chain is used: gost serves SOCKS5 directly on the relay and
// the exit is the relay itself.
// ClientID / InboundID record which panel client and inbound node the
// relay is for: after deploy, that client goes online via this relay.
type XRSocks5Relay struct {
	Id        int    `json:"id" gorm:"primaryKey;autoIncrement"`
	RelayID   int    `json:"relayId" gorm:"index;not null"`
	ClientID  int    `json:"clientId" gorm:"default:0"`
	InboundID int    `json:"inboundId" gorm:"default:0"`
	SocksIP   string `json:"socksIp" gorm:"default:''"`
	SocksPort int    `json:"socksPort" gorm:"not null"`
	Username  string `json:"username"`
	// Encrypted at rest, never serialized.
	PasswordEncrypted string `json:"-" gorm:"column:password_encrypted"`
	Status            string `json:"status" gorm:"default:pending"`
	DeployedAt        int64  `json:"deployedAt" gorm:"default:0"`
	Log               string `json:"log" gorm:"type:text"`
	CreatedAt         int64  `json:"createdAt" gorm:"autoCreateTime:milli"`
	UpdatedAt         int64  `json:"updatedAt" gorm:"autoUpdateTime:milli"`
}

// EffectiveMode returns the binding's mode, defaulting to whole for
// rows created before the Mode column existed (blank mode).
func (b *XRRelayBinding) EffectiveMode() string {
	if b.Mode == BindingModeTunnel {
		return BindingModeTunnel
	}
	return BindingModeWhole
}

// TunnelParams returns this binding's tunnel identity, derived from
// its index. It fails for a row whose index was never assigned —
// load the row through the service (which backfills legacy rows)
// instead of calling this on a raw DB row.
func (b *XRRelayBinding) TunnelParams() (TunnelParams, error) {
	if b.TunnelIndex == nil {
		return TunnelParams{}, fmt.Errorf("binding %d has no tunnel index assigned yet — reload it through the service", b.Id)
	}
	return TunnelParamsForIndex(*b.TunnelIndex)
}

// fillTunnelDerived fills the API-only tunnel fields from tp.
func (b *XRRelayBinding) fillTunnelDerived(tp TunnelParams) {
	b.TunnelInterface = tp.Interface
	b.TunnelRelayIP = tp.RelayIP
	b.TunnelLandingIP = tp.LandingIP
}

func (XRSocks5Relay) TableName() string { return "xr_socks5_relays" }

// XRSocks5RelayView is the API shape: password reduced to a flag.
type XRSocks5RelayView struct {
	XRSocks5Relay
	PasswordConfigured bool `json:"passwordConfigured"`
}

// ToView strips credential material from a SOCKS5 relay row.
func (r *XRSocks5Relay) ToView() XRSocks5RelayView {
	return XRSocks5RelayView{
		XRSocks5Relay:      *r,
		PasswordConfigured: r.PasswordEncrypted != "",
	}
}

// XRNginxProxy is an Nginx reverse-proxy entry (panel domain -> upstream).
// ServerID 0 means the panel host itself; otherwise the config is deployed
// to that server over SSH.
type XRNginxProxy struct {
	Id              int    `json:"id" gorm:"primaryKey;autoIncrement"`
	ServerID        int    `json:"serverId" gorm:"default:0"`
	Name            string `json:"name" gorm:"not null"`
	Domain          string `json:"domain" gorm:"not null"`
	ListenPort      int    `json:"listenPort" gorm:"default:443"`
	UpstreamAddress string `json:"upstreamAddress" gorm:"not null"`
	UpstreamPort    int    `json:"upstreamPort" gorm:"not null"`
	EnableTLS       bool   `json:"enableTls" gorm:"default:true"`
	CertPath        string `json:"certPath"`
	KeyPath         string `json:"keyPath"`
	Status          string `json:"status" gorm:"default:pending"`
	DeployedAt      int64  `json:"deployedAt" gorm:"default:0"`
	Log             string `json:"log" gorm:"type:text"`
	CreatedAt       int64  `json:"createdAt" gorm:"autoCreateTime:milli"`
	UpdatedAt       int64  `json:"updatedAt" gorm:"autoUpdateTime:milli"`
}

func (XRNginxProxy) TableName() string { return "xr_nginx_proxies" }

// XRRelayConfig is the single-row subscription-replacement policy
// (xr_relay_config, id always 1). AutoReplace defaults to true; when
// false, subscriptions are served exactly as generated. DisplayAddress
// Override, when set, wins over every mapping.
type XRRelayConfig struct {
	Id int `json:"id" gorm:"primaryKey"`
	// AutoReplace has NO gorm default tag on purpose: a `default:true`
	// tag makes GORM rewrite an explicitly stored false back to true
	// on Create. The default (true) is applied in code by
	// GetRelayConfig / LoadRelayConfig when no row exists.
	AutoReplace            bool   `json:"autoReplace"`
	DisplayAddressOverride string `json:"displayAddressOverride" gorm:"default:''"`
	// PanelDomain, when set, is the single display address used for
	// whole-server (and single-port) subscription replacement instead of
	// each relay server's own address — so subscriptions show the panel
	// domain (e.g. zroo.ccwu.cc) for every relayed node, never a mix of
	// relay IP for one node and domain for another. Empty keeps the old
	// behaviour (each relay's own address). DisplayAddressOverride,
	// when set, still wins over this.
	PanelDomain string `json:"panelDomain" gorm:"default:''"`
	UpdatedAt   int64  `json:"updatedAt" gorm:"autoUpdateTime:milli"`
}

func (XRRelayConfig) TableName() string { return "xr_relay_config" }

// XREgress is one egress exit on an XRPanel server: a gost SOCKS5
// listener on the server, bound to its tunnel address (10.99.0.2 for
// the landing of a binding), that forwards traffic to the internet
// through that server's own gateway. The panel host's Xray dials it
// for every inbound whose XREgressServerID points at this server
// (see InjectInboundEgress): that is the centralized-Xray layout —
// the landing runs no Xray, it only exits traffic.
//
// One egress per server (unique server_id): the SOCKS listener is
// per-server, and every inbound that uses the server shares it. The
// credentials are generated by the panel (username "egress", a random
// password), stored encrypted, and never serialized.
type XREgress struct {
	Id        int    `json:"id" gorm:"primaryKey;autoIncrement"`
	ServerId  int    `json:"serverId" gorm:"uniqueIndex;not null"`
	SocksPort int    `json:"socksPort" gorm:"default:1080"`
	Username  string `json:"username" gorm:"default:'egress'"`
	// Encrypted at rest, never serialized.
	PasswordEncrypted string `json:"-" gorm:"column:password_encrypted"`
	Status            string `json:"status" gorm:"default:pending"`
	DeployedAt        int64  `json:"deployedAt" gorm:"default:0"`
	Log               string `json:"log" gorm:"type:text"`
	CreatedAt         int64  `json:"createdAt" gorm:"autoCreateTime:milli"`
	UpdatedAt         int64  `json:"updatedAt" gorm:"autoUpdateTime:milli"`
}

func (XREgress) TableName() string { return "xr_egresses" }

// XREgressView is the API shape: password reduced to a flag.
type XREgressView struct {
	XREgress
	PasswordConfigured bool `json:"passwordConfigured"`
}

// ToView strips credential material from an egress row.
func (e *XREgress) ToView() XREgressView {
	return XREgressView{
		XREgress:           *e,
		PasswordConfigured: e.PasswordEncrypted != "",
	}
}

// XRRemoteInbound records one inbound that runs on an XRPanel server
// other than (or as a standalone unit on) the panel host. The inbound
// itself lives in the panel's inbounds table (so subscription generation
// sees it); this row only tracks where its core actually runs and the
// deploy log. Status follows the same pending/deployed/failed set as
// bindings and rules.
type XRRemoteInbound struct {
	Id         int    `json:"id" gorm:"primaryKey;autoIncrement"`
	InboundId  int    `json:"inboundId" gorm:"uniqueIndex;not null"`
	ServerId   int    `json:"serverId" gorm:"index;not null"`
	Core       string `json:"core" gorm:"default:'xray'"`
	Status     string `json:"status" gorm:"default:pending"`
	DeployedAt int64  `json:"deployedAt" gorm:"default:0"`
	Log        string `json:"log" gorm:"type:text"`
	CreatedAt  int64  `json:"createdAt" gorm:"autoCreateTime:milli"`
	UpdatedAt  int64  `json:"updatedAt" gorm:"autoUpdateTime:milli"`
}

func (XRRemoteInbound) TableName() string { return "xr_remote_inbounds" }

// AllModels returns every XRPanel model for AutoMigrate.
func AllModels() []any {
	return []any{
		&XRServer{},
		&XRRelayBinding{},
		&XRRelayRule{},
		&XRSocks5Relay{},
		&XRNginxProxy{},
		&XRRelayConfig{},
		&XRRemoteInbound{},
		&XREgress{},
	}
}
