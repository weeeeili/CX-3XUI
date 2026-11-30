package xrpanel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/util/random"

	"gorm.io/gorm"
)

// maxStoredLog caps the deploy log kept per row so a verbose ssh -v run
// cannot bloat the database.
const maxStoredLog = 64 * 1024

func truncateLog(log string) string {
	if len(log) <= maxStoredLog {
		return log
	}
	return log[len(log)-maxStoredLog:]
}

// Service is the CRUD + deploy layer for the relay module. It owns the
// *gorm.DB (passed in by the caller — this package must not import the
// database package, which imports this package for AutoMigrate).
type Service struct {
	DB       *gorm.DB
	Deployer *Deployer
	// XrayReloader reloads the panel host's Xray after a SOCKS5 deploy
	// or cancel, so the injected outbound + routing rule take effect.
	// It is wired by RegisterRoutes (web.go passes the panel's
	// XrayService.RestartXray); this package must not import
	// internal/web/service (import cycle), so the reload is a callback
	// instead of a direct call. Nil in tests or unwired builds: deploy
	// and cancel fail clearly rather than silently leaving the routing
	// stale.
	XrayReloader func() error
	// LocalRunner runs a shell script on the panel host itself (the
	// egress probe dials the tunnel address from here). Nil means
	// runLocal (bash -s, 30s timeout). Tests set it to a fake so the
	// probe never touches the real network.
	LocalRunner func(ctx context.Context, script string) (string, error)
}

// runLocalScript runs a script on the panel host, via LocalRunner when
// set (tests) or runLocal otherwise.
func (s *Service) runLocalScript(ctx context.Context, script string) (string, error) {
	if s.LocalRunner != nil {
		return s.LocalRunner(ctx, script)
	}
	return runLocal(ctx, script)
}

// NewService builds a Service. db must be non-nil.
func NewService(db *gorm.DB) *Service {
	return &Service{DB: db, Deployer: NewDeployer()}
}

func nowMilli() int64 { return time.Now().UnixMilli() }

// --- Servers ---

// ServerInput is the write shape for a server. Password / PrivateKey are
// plaintext in the request only; they are encrypted before storage and
// never read back out.
type ServerInput struct {
	Name          string `json:"name"`
	Address       string `json:"address"`
	SSHPort       int    `json:"sshPort"`
	Username      string `json:"username"`
	AuthType      string `json:"authType"`
	Password      string `json:"password"`
	PrivateKey    string `json:"privateKey"`
	ReservedPorts string `json:"reservedPorts"`
	Remark        string `json:"remark"`
	// ClearPassword / ClearPrivateKey remove the stored credential.
	ClearPassword   bool `json:"clearPassword"`
	ClearPrivateKey bool `json:"clearPrivateKey"`
}

func (in *ServerInput) validate() error {
	if strings.TrimSpace(in.Name) == "" {
		return errors.New("name is required")
	}
	if strings.TrimSpace(in.Address) == "" {
		return errors.New("address is required")
	}
	if in.SSHPort < 0 || in.SSHPort > 65535 {
		return errors.New("sshPort must be 1-65535")
	}
	if in.AuthType != "" && in.AuthType != "password" && in.AuthType != "key" {
		return errors.New("authType must be password or key")
	}
	return nil
}

func (s *Service) applyServerInput(row *XRServer, in *ServerInput) error {
	row.Name = strings.TrimSpace(in.Name)
	row.Address = strings.TrimSpace(in.Address)
	if in.SSHPort > 0 {
		row.SSHPort = in.SSHPort
	}
	if in.Username != "" {
		row.Username = in.Username
	}
	if in.AuthType != "" {
		row.AuthType = in.AuthType
	}
	row.ReservedPorts = FormatReservedPorts(ParseReservedPorts(in.ReservedPorts))
	row.Remark = in.Remark
	if in.ClearPassword {
		row.PasswordEncrypted = ""
	}
	if in.ClearPrivateKey {
		row.PrivateKeyEncrypted = ""
	}
	if in.Password != "" {
		enc, err := EncryptSecret(in.Password)
		if err != nil {
			return err
		}
		row.PasswordEncrypted = enc
	}
	if in.PrivateKey != "" {
		enc, err := EncryptSecret(in.PrivateKey)
		if err != nil {
			return err
		}
		row.PrivateKeyEncrypted = enc
	}
	return nil
}

// ListServers returns all servers as views (credentials as flags only).
func (s *Service) ListServers() ([]XRServerView, error) {
	var rows []XRServer
	if err := s.DB.Order("id asc").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]XRServerView, len(rows))
	for i := range rows {
		out[i] = rows[i].ToView()
	}
	return out, nil
}

// GetServer loads one server row (with encrypted fields; use ToView for API output).
func (s *Service) GetServer(id int) (*XRServer, error) {
	var row XRServer
	if err := s.DB.First(&row, id).Error; err != nil {
		return nil, err
	}
	return &row, nil
}

// AddServer creates a server. When ReservedPorts is empty it is pre-filled
// with the panel port, so a fresh server is safe for whole-server DNAT.
func (s *Service) AddServer(in *ServerInput) (*XRServer, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	row := &XRServer{SSHPort: 22, Username: "root", AuthType: "password"}
	if err := s.applyServerInput(row, in); err != nil {
		return nil, err
	}
	if err := s.DB.Create(row).Error; err != nil {
		return nil, err
	}
	return row, nil
}

// UpdateServer updates a server. Omitted credential fields keep the stored
// value; empty ReservedPorts keeps the stored value too.
func (s *Service) UpdateServer(id int, in *ServerInput) (*XRServer, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	row, err := s.GetServer(id)
	if err != nil {
		return nil, err
	}
	oldReserved := row.ReservedPorts
	if err := s.applyServerInput(row, in); err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.ReservedPorts) == "" && !strings.Contains(in.ReservedPorts, ",") {
		row.ReservedPorts = oldReserved
	}
	if err := s.DB.Save(row).Error; err != nil {
		return nil, err
	}
	return row, nil
}

// DeleteServer removes a server that is not referenced by any binding,
// rule or SOCKS5 relay.
func (s *Service) DeleteServer(id int) error {
	var n int64
	for _, q := range []struct {
		model any
		col   string
	}{
		{&XRRelayBinding{}, "relay_id"},
		{&XRRelayBinding{}, "landing_id"},
		{&XRRelayRule{}, "relay_id"},
		{&XRRelayRule{}, "landing_id"},
		{&XRSocks5Relay{}, "relay_id"},
	} {
		if err := s.DB.Model(q.model).Where(q.col+" = ?", id).Count(&n).Error; err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("server is still referenced by relay configuration; remove those first")
		}
	}
	return s.DB.Delete(&XRServer{}, id).Error
}

// TestServerSSH runs `echo xrpanel-ok` on the server.
func (s *Service) TestServerSSH(ctx context.Context, id int) (string, error) {
	row, err := s.GetServer(id)
	if err != nil {
		return "", err
	}
	if !row.AuthConfigured() {
		return "", errors.New("no credential configured for this server")
	}
	return TestSSH(ctx, s.Deployer.SSH, row)
}

// UsedListenPorts returns every listen port already taken by single-port
// rules (and SOCKS5 relays) on one relay server, for random-port avoidance.
func (s *Service) UsedListenPorts(relayID int) ([]int, error) {
	var rules []XRRelayRule
	if err := s.DB.Where("relay_id = ?", relayID).Find(&rules).Error; err != nil {
		return nil, err
	}
	var socks []XRSocks5Relay
	if err := s.DB.Where("relay_id = ?", relayID).Find(&socks).Error; err != nil {
		return nil, err
	}
	used := make([]int, 0, len(rules)+len(socks))
	for _, r := range rules {
		used = append(used, r.ListenPort)
	}
	for _, r := range socks {
		used = append(used, r.SocksPort)
	}
	return used, nil
}

// RandomListenPort picks a free random listen port for a new rule on relay.
func (s *Service) RandomListenPort(relayID int) (int, error) {
	relay, err := s.GetServer(relayID)
	if err != nil {
		return 0, err
	}
	used, err := s.UsedListenPorts(relayID)
	if err != nil {
		return 0, err
	}
	avoid := BuildAvoidSet(used, ParseReservedPorts(relay.ReservedPorts), relay.SSHPort, DefaultWireGuardPort)
	port := PickRandomPort(avoid)
	if port == 0 {
		return 0, errors.New("no free relay port in 20000-39999")
	}
	return port, nil
}

// --- Relay bindings (whole-server) ---

// BindingInput is the write shape for a whole-server binding.
type BindingInput struct {
	RelayID      int    `json:"relayId"`
	LandingID    int    `json:"landingId"`
	WGPort       int    `json:"wgPort"`
	TunnelSubnet string `json:"tunnelSubnet"`
}

func (in *BindingInput) validate() error {
	if in.RelayID <= 0 || in.LandingID <= 0 {
		return errors.New("relayId and landingId are required")
	}
	if in.RelayID == in.LandingID {
		return errors.New("relay and landing must be different servers")
	}
	if in.WGPort < 0 || in.WGPort > 65535 {
		return errors.New("wgPort must be 1-65535")
	}
	return nil
}

func (s *Service) ListBindings() ([]XRRelayBinding, error) {
	var rows []XRRelayBinding
	if err := s.DB.Order("id asc").Find(&rows).Error; err != nil {
		return nil, err
	}
	for i := range rows {
		if _, err := s.resolveBindingTunnel(&rows[i]); err != nil {
			return nil, err
		}
	}
	return rows, nil
}

func (s *Service) GetBinding(id int) (*XRRelayBinding, error) {
	var row XRRelayBinding
	if err := s.DB.First(&row, id).Error; err != nil {
		return nil, err
	}
	if _, err := s.resolveBindingTunnel(&row); err != nil {
		return nil, err
	}
	return &row, nil
}

func (s *Service) AddBinding(in *BindingInput) (*XRRelayBinding, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	if _, err := s.GetServer(in.RelayID); err != nil {
		return nil, fmt.Errorf("relay server not found: %w", err)
	}
	if _, err := s.GetServer(in.LandingID); err != nil {
		return nil, fmt.Errorf("landing server not found: %w", err)
	}
	// Tunnel identity is derived, never typed: backfill legacy rows
	// first (the earliest binding keeps index 0), then take the
	// smallest free index (a deleted binding's index may be reused —
	// deleting requires cancel first, which removes the tunnel
	// config and keys from both servers). The WireGuard
	// listen port defaults to 51820+index — two bindings on the same
	// relay cannot share one (each wg interface binds its own UDP
	// socket). in.TunnelSubnet is ignored: the /30 comes from the
	// index. All of it happens in one transaction so two concurrent
	// creates cannot take the same index.
	var row *XRRelayBinding
	if err := s.DB.Transaction(func(tx *gorm.DB) error {
		index, err := allocateTunnelIndex(tx)
		if err != nil {
			return err
		}
		tp, err := TunnelParamsForIndex(index)
		if err != nil {
			return err
		}
		wgPort := in.WGPort
		if wgPort == 0 {
			wgPort = DefaultWireGuardPort + index
		}
		row = &XRRelayBinding{
			RelayID: in.RelayID, LandingID: in.LandingID,
			WGPort: wgPort, TunnelSubnet: tp.Subnet, TunnelIndex: &index,
			Status: StatusPending,
		}
		if err := tx.Create(row).Error; err != nil {
			return err
		}
		row.fillTunnelDerived(tp)
		return nil
	}); err != nil {
		return nil, err
	}
	return row, nil
}

func (s *Service) UpdateBinding(id int, in *BindingInput) (*XRRelayBinding, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	row, err := s.GetBinding(id)
	if err != nil {
		return nil, err
	}
	if row.Status == StatusDeployed {
		return nil, errors.New("binding is deployed — cancel the deploy before changing it")
	}
	row.RelayID, row.LandingID = in.RelayID, in.LandingID
	if in.WGPort > 0 {
		row.WGPort = in.WGPort
	}
	// TunnelSubnet / TunnelIndex are derived from the index and never
	// edited: a custom subnet stored by an older version is replaced
	// by the derived /30 on save.
	if tp, err := row.TunnelParams(); err == nil {
		row.TunnelSubnet = tp.Subnet
		row.fillTunnelDerived(tp)
	}
	if err := s.DB.Save(row).Error; err != nil {
		return nil, err
	}
	return row, nil
}

func (s *Service) DeleteBinding(id int) error {
	row, err := s.GetBinding(id)
	if err != nil {
		return err
	}
	if row.Status == StatusDeployed {
		return errors.New("binding is deployed — cancel the deploy before deleting it")
	}
	return s.DB.Delete(&XRRelayBinding{}, id).Error
}

func (s *Service) loadBindingServers(b *XRRelayBinding) (relay, landing *XRServer, err error) {
	relay, err = s.GetServer(b.RelayID)
	if err != nil {
		return nil, nil, fmt.Errorf("relay server not found: %w", err)
	}
	landing, err = s.GetServer(b.LandingID)
	if err != nil {
		return nil, nil, fmt.Errorf("landing server not found: %w", err)
	}
	if !relay.AuthConfigured() {
		return nil, nil, fmt.Errorf("relay server %q has no credential configured", relay.Name)
	}
	if !landing.AuthConfigured() {
		return nil, nil, fmt.Errorf("landing server %q has no credential configured", landing.Name)
	}
	return relay, landing, nil
}

// checkBindingDeployConflicts refuses a binding deploy that would
// silently break another deployed binding. Two rules, both checked
// before anything is written or SSHed:
//
//  1. WireGuard listen port: two bindings on the same relay cannot
//     share one — each wg interface binds its own UDP socket, so the
//     second `wg-quick up` would fail (or worse, flap). New bindings
//     default to 51820+index, so this only fires when the operator
//     typed the same port twice.
//  2. Whole mode: at most one deployed whole-mode binding — the DNAT
//     chain XR-RELAY is shared per relay and DNATs everything to a
//     single landing, so a second whole-mode binding would steal the
//     first one's traffic. Tunnel mode has no such limit.
func (s *Service) checkBindingDeployConflicts(b *XRRelayBinding) error {
	wgPort := b.WGPort
	if wgPort == 0 {
		wgPort = DefaultWireGuardPort
	}
	var clash []XRRelayBinding
	if err := s.DB.Where("id <> ? AND status = ? AND relay_id = ? AND wg_port = ?", b.Id, StatusDeployed, b.RelayID, wgPort).Find(&clash).Error; err != nil {
		return err
	}
	if len(clash) > 0 {
		suggest := DefaultWireGuardPort
		if tp, err := b.TunnelParams(); err == nil {
			suggest = DefaultWireGuardPort + tp.Index
		}
		return fmt.Errorf("无法部署：中继服务器上的 WireGuard 端口 %d 已被已部署的绑定 %d 占用——请把本绑定的 WireGuard 端口改成空闲端口（如 %d）再部署", wgPort, clash[0].Id, suggest)
	}
	if b.EffectiveMode() == BindingModeWhole {
		var others []XRRelayBinding
		// Blank mode counts as whole (rows predating the Mode column).
		if err := s.DB.Where("id <> ? AND status = ? AND (mode = ? OR mode = '')", b.Id, StatusDeployed, BindingModeWhole).Find(&others).Error; err != nil {
			return err
		}
		if len(others) > 0 {
			return fmt.Errorf("无法部署整机中转绑定：已有另一个整机模式绑定（%d）处于已部署状态。整机模式共用 DNAT 链 XR-RELAY，同一时间只能部署一个整机模式绑定；如需新增出口，请把新绑定设为纯隧道模式", others[0].Id)
		}
	}
	return nil
}

// otherDeployedWGPorts returns the WireGuard listen ports of the
// deployed bindings on relayID other than excludeID. A whole-mode
// DNAT chain must skip those ports, or it would forward another
// binding's handshake packets to its own landing.
func (s *Service) otherDeployedWGPorts(relayID, excludeID int) ([]int, error) {
	var rows []XRRelayBinding
	if err := s.DB.Where("relay_id = ? AND status = ? AND id <> ?", relayID, StatusDeployed, excludeID).Find(&rows).Error; err != nil {
		return nil, err
	}
	seen := make(map[int]bool, len(rows))
	out := make([]int, 0, len(rows))
	for _, b := range rows {
		p := b.WGPort
		if p == 0 {
			p = DefaultWireGuardPort
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out, nil
}

// refreshWholeBindingOnRelay schedules a debounced refresh of the
// deployed whole-mode binding on relayID, if any. Used after a tunnel
// binding is deployed on the same relay: the whole binding's live
// DNAT chain was built before the new WireGuard port existed, and
// only a re-deploy adds it to the skip list.
func (s *Service) refreshWholeBindingOnRelay(relayID int) {
	var rows []XRRelayBinding
	if err := s.DB.Where("relay_id = ? AND status = ?", relayID, StatusDeployed).Find(&rows).Error; err != nil {
		return
	}
	for _, b := range rows {
		if b.EffectiveMode() == BindingModeWhole {
			ScheduleWholeBindingRefresh(s.DB)
			return
		}
	}
}

// DeployBinding runs the two-step whole-server deploy and persists the
// outcome: success marks deployed + time, failure stores the full log.
// Before deploying it re-syncs the relay's reserved ports from every
// inbound that serves on it (item 1), so a redeploy picks up ports
// added since the last deploy.
func (s *Service) DeployBinding(ctx context.Context, id int) (*XRRelayBinding, error) {
	return s.deployBinding(ctx, id, false)
}

// deployBinding is DeployBinding with removeChain: true only for a
// whole->tunnel mode switch, where this binding's own XR-RELAY chain
// must be removed (see relayWGScript).
func (s *Service) deployBinding(ctx context.Context, id int, removeChain bool) (*XRRelayBinding, error) {
	row, err := s.GetBinding(id)
	if err != nil {
		return nil, err
	}
	tp, err := s.resolveBindingTunnel(row)
	if err != nil {
		return nil, err
	}
	if err := s.checkBindingDeployConflicts(row); err != nil {
		return nil, err
	}
	if _, err := s.SyncReservedInboundPorts(row.RelayID); err != nil {
		return nil, err
	}
	relay, landing, err := s.loadBindingServers(row)
	if err != nil {
		return nil, err
	}
	// The DNAT skip list covers this binding's WireGuard port plus
	// the ports of the other deployed bindings on the same relay.
	reserved := ReservedPortsFor(relay, row.WGPort)
	if extra, err := s.otherDeployedWGPorts(row.RelayID, row.Id); err != nil {
		return nil, err
	} else {
		reserved = mergePorts(reserved, extra)
	}
	log, err := s.Deployer.DeployBinding(ctx, row, relay, landing, reserved, tp, removeChain)
	row.Log = truncateLog(log)
	if err != nil {
		row.Status = StatusFailed
		_ = s.DB.Save(row).Error
		return row, err
	}
	row.Status = StatusDeployed
	row.DeployedAt = nowMilli()
	_ = s.DB.Save(row).Error
	if row.EffectiveMode() == BindingModeTunnel {
		s.refreshWholeBindingOnRelay(row.RelayID)
	}
	return row, nil
}

// CancelBinding tears the binding down (landing exit restored first) and
// returns it to pending.
func (s *Service) CancelBinding(ctx context.Context, id int) (*XRRelayBinding, error) {
	row, err := s.GetBinding(id)
	if err != nil {
		return nil, err
	}
	relay, landing, err := s.loadBindingServers(row)
	if err != nil {
		return nil, err
	}
	log, err := s.Deployer.CancelBinding(ctx, row, relay, landing)
	row.Log = truncateLog(log)
	if err != nil {
		row.Status = StatusFailed
		_ = s.DB.Save(row).Error
		return row, err
	}
	row.Status = StatusPending
	row.DeployedAt = 0
	_ = s.DB.Save(row).Error
	return row, nil
}

// UpdateBindingDeploy re-applies a binding's current reserved-port /
// DNAT rules without requiring cancel-then-deploy (item 2). It is
// DeployBinding for an already-deployed binding: the reserved ports
// are re-synced from the inbounds first, then the two-step deploy
// re-runs and re-marks the binding deployed with a fresh timestamp.
// The deploy script is idempotent (it stops the old tunnel units and
// rewrites the iptables chain), so re-running it is a refresh, not a
// second tunnel.
func (s *Service) UpdateBindingDeploy(ctx context.Context, id int) (*XRRelayBinding, error) {
	row, err := s.GetBinding(id)
	if err != nil {
		return nil, err
	}
	if row.Status != StatusDeployed {
		return nil, fmt.Errorf("binding %d is not deployed — use deploy, not update", id)
	}
	return s.DeployBinding(ctx, id)
}

// ReserveInboundPort adds one inbound port to a server's reserved
// ports (item 1). It is idempotent and never removes anything. It
// refuses system ports (panel 3500, subscription 2096, the server's
// SSH port, the WireGuard port) — those are already reserved by
// ReservedPortsFor and must never be handed to an inbound.
func (s *Service) ReserveInboundPort(serverID, port int) (bool, error) {
	if port < 1 || port > 65535 {
		return false, fmt.Errorf("port %d is out of range 1-65535", port)
	}
	server, err := s.GetServer(serverID)
	if err != nil {
		return false, err
	}
	if IsSystemReservedPort(server, port, DefaultWireGuardPort) {
		return false, fmt.Errorf("port %d is a system port on %q (panel 3500 / subscription 2096 / SSH / WireGuard) and cannot be an inbound port", port, server.Name)
	}
	next := AddReservedPort(server.ReservedPorts, port)
	if next == server.ReservedPorts {
		return false, nil
	}
	if err := s.DB.Model(&XRServer{}).Where("id = ?", serverID).Update("reserved_ports", next).Error; err != nil {
		return false, err
	}
	return true, nil
}

// SyncReservedInboundPorts re-derives one relay server's inbound
// reserved ports from the panel DB and returns the ports newly added.
// Which ports belong on the relay depends on where the inbound runs:
//   - local inbounds (no deployed remote row) run on the panel host,
//     which in the standard setup IS the relay — their ports must be
//     reserved so the whole-server DNAT does not forward them away
//     (US-1 27150 on zoro is the live example);
//   - remote inbounds deployed TO this relay also run here, so their
//     ports are reserved the same way;
//   - remote inbounds deployed to a DIFFERENT server are NOT reserved
//     here: their traffic must DNAT through the relay to the target
//     (HK-1 21858 on greencloud, reached via zoro:21858, is the live
//     example — reserving it on zoro would break the node).
func (s *Service) SyncReservedInboundPorts(relayID int) ([]int, error) {
	var deployed []XRRemoteInbound
	if err := s.DB.Where("status = ?", StatusDeployed).Find(&deployed).Error; err != nil {
		return nil, err
	}
	remoteTarget := map[int]int{} // inbound id -> target server id
	for _, r := range deployed {
		remoteTarget[r.InboundId] = r.ServerId
	}
	var locals []model.Inbound
	if err := s.DB.Find(&locals).Error; err != nil {
		return nil, err
	}
	added := []int{}
	for _, ib := range locals {
		if target, isRemote := remoteTarget[ib.Id]; isRemote && target != relayID {
			continue // served on another server: DNAT must forward it
		}
		if ok, err := s.ReserveInboundPort(relayID, ib.Port); err != nil {
			return added, err
		} else if ok {
			added = append(added, ib.Port)
		}
	}
	return added, nil
}

// ReserveInboundPortOnDeployedRelays adds one inbound port to the
// reserved ports of every relay of a currently deployed whole-server
// binding (item 1, local-inbound path): a new local inbound must not
// be DNATed away by a binding that was deployed before the inbound
// existed.
func (s *Service) ReserveInboundPortOnDeployedRelays(port int) error {
	var bindings []XRRelayBinding
	if err := s.DB.Where("status = ?", StatusDeployed).Find(&bindings).Error; err != nil {
		return err
	}
	seen := map[int]bool{}
	for _, b := range bindings {
		if seen[b.RelayID] {
			continue
		}
		seen[b.RelayID] = true
		if _, err := s.ReserveInboundPort(b.RelayID, port); err != nil {
			return err
		}
	}
	return nil
}

// --- Relay rules (single-port) ---

// RuleInput is the write shape for a single-port rule.
type RuleInput struct {
	RelayID    int    `json:"relayId"`
	LandingID  int    `json:"landingId"`
	ListenPort int    `json:"listenPort"`
	TargetPort int    `json:"targetPort"`
	Protocol   string `json:"protocol"`
	Tool       string `json:"tool"`
	Enabled    *bool  `json:"enabled"`
	// RandomListenPort asks the server to pick a free random listen port.
	RandomListenPort bool `json:"randomListenPort"`
}

func (in *RuleInput) validate() error {
	if in.RelayID <= 0 || in.LandingID <= 0 {
		return errors.New("relayId and landingId are required")
	}
	if in.RelayID == in.LandingID {
		return errors.New("relay and landing must be different servers")
	}
	if !in.RandomListenPort && (in.ListenPort < 1 || in.ListenPort > 65535) {
		return errors.New("listenPort must be 1-65535 (or set randomListenPort)")
	}
	if in.TargetPort < 1 || in.TargetPort > 65535 {
		return errors.New("targetPort must be 1-65535")
	}
	if in.Protocol != "" && in.Protocol != "tcp" && in.Protocol != "udp" && in.Protocol != "tcp+udp" {
		return errors.New("protocol must be tcp, udp or tcp+udp")
	}
	if in.Tool != "" && in.Tool != "gost" && in.Tool != "realm" && in.Tool != "socat" && in.Tool != "iptables" {
		return errors.New("tool must be gost, realm, socat or iptables")
	}
	return nil
}

func (s *Service) ListRules() ([]XRRelayRule, error) {
	var rows []XRRelayRule
	if err := s.DB.Order("id asc").Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

func (s *Service) GetRule(id int) (*XRRelayRule, error) {
	var row XRRelayRule
	if err := s.DB.First(&row, id).Error; err != nil {
		return nil, err
	}
	return &row, nil
}

func (s *Service) checkRulePortConflict(relayID, listenPort, excludeID int) error {
	var n int64
	q := s.DB.Model(&XRRelayRule{}).Where("relay_id = ? AND listen_port = ?", relayID, listenPort)
	if excludeID > 0 {
		q = q.Where("id <> ?", excludeID)
	}
	if err := q.Count(&n).Error; err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("listen port %d is already used by another rule on this relay", listenPort)
	}
	var socks []XRSocks5Relay
	if err := s.DB.Where("relay_id = ? AND socks_port = ?", relayID, listenPort).Find(&socks).Error; err != nil {
		return err
	}
	if len(socks) > 0 {
		return fmt.Errorf("listen port %d is already used by a SOCKS5 relay on this relay", listenPort)
	}
	return nil
}

func (s *Service) AddRule(in *RuleInput) (*XRRelayRule, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	if _, err := s.GetServer(in.RelayID); err != nil {
		return nil, fmt.Errorf("relay server not found: %w", err)
	}
	if _, err := s.GetServer(in.LandingID); err != nil {
		return nil, fmt.Errorf("landing server not found: %w", err)
	}
	row := &XRRelayRule{
		RelayID: in.RelayID, LandingID: in.LandingID,
		TargetPort: in.TargetPort, Protocol: "tcp+udp", Tool: "gost",
		Enabled: true, Status: StatusPending,
	}
	if in.Protocol != "" {
		row.Protocol = in.Protocol
	}
	if in.Tool != "" {
		row.Tool = in.Tool
	}
	if in.Enabled != nil {
		row.Enabled = *in.Enabled
	}
	if in.RandomListenPort {
		port, err := s.RandomListenPort(in.RelayID)
		if err != nil {
			return nil, err
		}
		row.ListenPort = port
	} else {
		row.ListenPort = in.ListenPort
		if err := s.checkRulePortConflict(in.RelayID, row.ListenPort, 0); err != nil {
			return nil, err
		}
	}
	if err := s.DB.Create(row).Error; err != nil {
		return nil, err
	}
	return row, nil
}

func (s *Service) UpdateRule(id int, in *RuleInput) (*XRRelayRule, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	row, err := s.GetRule(id)
	if err != nil {
		return nil, err
	}
	if row.Status == StatusDeployed {
		return nil, errors.New("rule is deployed — cancel the deploy before changing its ports or tool")
	}
	if in.RandomListenPort {
		port, err := s.RandomListenPort(in.RelayID)
		if err != nil {
			return nil, err
		}
		row.ListenPort = port
	} else if in.ListenPort > 0 {
		if err := s.checkRulePortConflict(in.RelayID, in.ListenPort, id); err != nil {
			return nil, err
		}
		row.ListenPort = in.ListenPort
	}
	row.RelayID, row.LandingID, row.TargetPort = in.RelayID, in.LandingID, in.TargetPort
	if in.Protocol != "" {
		row.Protocol = in.Protocol
	}
	if in.Tool != "" {
		row.Tool = in.Tool
	}
	if in.Enabled != nil {
		row.Enabled = *in.Enabled
	}
	if err := s.DB.Save(row).Error; err != nil {
		return nil, err
	}
	return row, nil
}

func (s *Service) DeleteRule(id int) error {
	row, err := s.GetRule(id)
	if err != nil {
		return err
	}
	if row.Status == StatusDeployed {
		return errors.New("rule is deployed — cancel the deploy before deleting it")
	}
	if err := s.DB.Delete(&XRRelayRule{}, id).Error; err != nil {
		return err
	}
	// The listen port was reserved on the relay at deploy time (so a
	// whole-mode DNAT chain cannot steal the rule's traffic); release
	// it now unless something else still needs it there.
	_, _ = s.ReleaseInboundPortIfUnused(row.RelayID, row.ListenPort, 0)
	return nil
}

// sharedSNATProtos returns the protocols whose SNAT line another
// deployed rule on the same relay still needs. A rule's SNAT line is
// keyed by (landing address, target port, protocol), so any other
// deployed rule on this relay with the same landing address and
// target port that covers the same protocol shares the identical
// line. On any database error it fails closed and keeps all of this
// rule's SNAT protocols: a stale line is harmless, but deleting a
// line a live rule still needs would break its forwarding until it
// is redeployed.
func (s *Service) sharedSNATProtos(row *XRRelayRule, landing *XRServer) []string {
	failClosed := func() []string { return ruleDNATProtos(row) }
	var others []XRRelayRule
	if err := s.DB.Where("id <> ? AND relay_id = ? AND target_port = ? AND status = ?", row.Id, row.RelayID, row.TargetPort, StatusDeployed).Find(&others).Error; err != nil {
		return failClosed()
	}
	if len(others) == 0 {
		return nil
	}
	var servers []XRServer
	if err := s.DB.Find(&servers).Error; err != nil {
		return failClosed()
	}
	addrByID := make(map[int]string, len(servers))
	for _, sv := range servers {
		addrByID[sv.Id] = sv.Address
	}
	keep := map[string]bool{}
	for _, o := range others {
		if addrByID[o.LandingID] != landing.Address {
			continue
		}
		for _, p := range ruleDNATProtos(&o) {
			keep[p] = true
		}
	}
	var out []string
	for p := range keep {
		out = append(out, p)
	}
	return out
}

func (s *Service) loadRuleServers(r *XRRelayRule) (relay, landing *XRServer, err error) {
	relay, err = s.GetServer(r.RelayID)
	if err != nil {
		return nil, nil, fmt.Errorf("relay server not found: %w", err)
	}
	landing, err = s.GetServer(r.LandingID)
	if err != nil {
		return nil, nil, fmt.Errorf("landing server not found: %w", err)
	}
	if !relay.AuthConfigured() {
		return nil, nil, fmt.Errorf("relay server %q has no credential configured", relay.Name)
	}
	return relay, landing, nil
}

// DeployRule deploys one single-port rule; a disabled rule must be
// enabled first.
func (s *Service) DeployRule(ctx context.Context, id int) (*XRRelayRule, error) {
	row, err := s.GetRule(id)
	if err != nil {
		return nil, err
	}
	if !row.Enabled {
		return nil, errors.New("rule is disabled — enable it before deploying")
	}
	relay, landing, err := s.loadRuleServers(row)
	if err != nil {
		return nil, err
	}
	log, err := s.Deployer.DeployRule(ctx, row, relay, landing)
	row.Log = truncateLog(log)
	if err != nil {
		row.Status = StatusFailed
		_ = s.DB.Save(row).Error
		return row, err
	}
	row.Status = StatusDeployed
	row.DeployedAt = nowMilli()
	_ = s.DB.Save(row).Error
	// The rule's listen port must be skipped by a whole-mode DNAT
	// chain on the same relay: the chain forwards every non-reserved
	// port to its landing, which would steal the rule's traffic
	// (and, depending on rule order, send it to the wrong target
	// port). Reserve it on the relay and refresh the whole-mode
	// binding there so the live chain picks it up. A failure to
	// reserve (e.g. a system port) only notes it in the log — the
	// rule itself is deployed; the operator can add the port to the
	// reserved list by hand.
	if _, err := s.ReserveInboundPort(row.RelayID, row.ListenPort); err != nil {
		// ReserveInboundPort refuses system ports; the rule still
		// works when its listen port is one, it just cannot be
		// protected from the DNAT chain — note it in the log.
		row.Log = truncateLog(row.Log + "\n=== note: listen port " + fmt.Sprint(row.ListenPort) + " could not be reserved on the relay (" + err.Error() + ") — a whole-server DNAT chain on this relay may forward its traffic ===\n")
		_ = s.DB.Save(row).Error
	}
	s.refreshWholeBindingOnRelay(row.RelayID)
	return row, nil
}

// CancelRule removes one single-port rule from the relay.
func (s *Service) CancelRule(ctx context.Context, id int) (*XRRelayRule, error) {
	row, err := s.GetRule(id)
	if err != nil {
		return nil, err
	}
	relay, landing, err := s.loadRuleServers(row)
	if err != nil {
		return nil, err
	}
	// The SNAT line is keyed by (landing address, target port,
	// protocol), so another deployed rule on the same relay to the
	// same landing:port shares the identical line — deleting it
	// would break the survivor. Only the protocols nobody else
	// still needs are deleted.
	keepSNAT := s.sharedSNATProtos(row, landing)
	log, err := s.Deployer.CancelRule(ctx, row, relay, landing, keepSNAT)
	row.Log = truncateLog(log)
	if err != nil {
		row.Status = StatusFailed
		_ = s.DB.Save(row).Error
		return row, err
	}
	row.Status = StatusPending
	row.DeployedAt = 0
	_ = s.DB.Save(row).Error
	return row, nil
}

// --- SOCKS5 relays ---

// Socks5Input is the write shape for a SOCKS5 relay: only the relay
// server plus the SOCKS5 account/password/port. SocksIP is the landing IP
// (exit IP), typed in by hand — the panel never SSHes to the landing
// machine, so its SOCKS5 must already be running there.
type Socks5Input struct {
	RelayID   int    `json:"relayId"`
	ClientID  int    `json:"clientId"`
	InboundID int    `json:"inboundId"`
	SocksIP   string `json:"socksIp"`
	SocksPort int    `json:"socksPort"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	// ClearPassword removes the stored password.
	ClearPassword bool `json:"clearPassword"`
}

func (in *Socks5Input) validate() error {
	if in.RelayID <= 0 {
		return errors.New("relayId is required")
	}
	if in.ClientID <= 0 {
		return errors.New("clientId is required — pick the client that will go online via this relay")
	}
	if in.InboundID <= 0 {
		return errors.New("inboundId is required — pick the inbound node for this relay")
	}
	if in.SocksPort < 1 || in.SocksPort > 65535 {
		return errors.New("socksPort must be 1-65535")
	}
	if ip := strings.TrimSpace(in.SocksIP); ip == "" {
		return errors.New("socksIp is required — fill in the landing IP (the exit IP) by hand")
	} else if net.ParseIP(ip) == nil {
		return fmt.Errorf("socksIp %q is not a valid IP address", ip)
	}
	return nil
}

// validateSocks5References checks the referenced client/inbound exist
// and the client is actually attached to the inbound, and that the
// SOCKS5 port does not collide with a system port, a relay rule, a
// remote inbound or another SOCKS5 entry on the same relay.
func (s *Service) validateSocks5References(in *Socks5Input, excludeID int) error {
	if err := in.validate(); err != nil {
		return err
	}
	relay, err := s.GetServer(in.RelayID)
	if err != nil {
		return fmt.Errorf("relay server not found: %w", err)
	}
	var client model.ClientRecord
	if err := s.DB.First(&client, in.ClientID).Error; err != nil {
		return fmt.Errorf("client %d not found: %w", in.ClientID, err)
	}
	var ib model.Inbound
	if err := s.DB.First(&ib, in.InboundID).Error; err != nil {
		return fmt.Errorf("inbound %d not found: %w", in.InboundID, err)
	}
	if err := s.checkClientAttachedToInbound(in.ClientID, in.InboundID); err != nil {
		return err
	}
	if IsSystemReservedPort(relay, in.SocksPort, DefaultWireGuardPort) {
		return fmt.Errorf("socksPort %d is a system port on %q (panel 3500 / subscription 2096 / SSH / WireGuard)", in.SocksPort, relay.Name)
	}
	var rules []XRRelayRule
	if err := s.DB.Find(&rules).Error; err == nil {
		for _, r := range rules {
			if r.RelayID == in.RelayID && r.ListenPort == in.SocksPort {
				return fmt.Errorf("socksPort %d is already a relay listen port on %q", in.SocksPort, relay.Name)
			}
		}
	}
	var socks []XRSocks5Relay
	if err := s.DB.Find(&socks).Error; err == nil {
		for _, r := range socks {
			if r.Id != excludeID && r.RelayID == in.RelayID && r.SocksPort == in.SocksPort {
				return fmt.Errorf("socksPort %d is already used by another SOCKS5 relay on %q", in.SocksPort, relay.Name)
			}
		}
	}
	var locals []model.Inbound
	if err := s.DB.Model(&model.Inbound{}).Select("port").Find(&locals).Error; err == nil {
		for _, l := range locals {
			if l.Port == in.SocksPort {
				return fmt.Errorf("socksPort %d is already used by a panel inbound", in.SocksPort)
			}
		}
	}
	var remotes []XRRemoteInbound
	if err := s.DB.Where("server_id = ?", in.RelayID).Find(&remotes).Error; err == nil {
		for _, r := range remotes {
			var rib model.Inbound
			if err := s.DB.First(&rib, r.InboundId).Error; err == nil && rib.Port == in.SocksPort {
				return fmt.Errorf("socksPort %d is already used by a remote inbound on %q", in.SocksPort, relay.Name)
			}
		}
	}
	return nil
}

// checkClientAttachedToInbound verifies the client is attached to the
// inbound: via the client_inbounds join table, or — for legacy
// inbounds whose clients live only in the settings JSON — via the
// settings clients list (matched by UUID or email).
func (s *Service) checkClientAttachedToInbound(clientID, inboundID int) error {
	var link model.ClientInbound
	if err := s.DB.Where("client_id = ? AND inbound_id = ?", clientID, inboundID).First(&link).Error; err == nil {
		return nil
	}
	var client model.ClientRecord
	if err := s.DB.First(&client, clientID).Error; err != nil {
		return fmt.Errorf("client %d not found: %w", clientID, err)
	}
	var ib model.Inbound
	if err := s.DB.First(&ib, inboundID).Error; err != nil {
		return fmt.Errorf("inbound %d not found: %w", inboundID, err)
	}
	settings, err := decodeJSONMap(ib.Settings, "settings")
	if err != nil {
		return err
	}
	if raw, ok := settings["clients"].([]any); ok {
		for _, c := range raw {
			if cm, ok := c.(map[string]any); ok {
				if id := firstString(cm, "id"); id != "" && id == client.UUID {
					return nil
				}
				if email := firstString(cm, "email"); email != "" && strings.EqualFold(email, client.Email) {
					return nil
				}
			}
		}
	}
	return fmt.Errorf("client %q (#%d) is not attached to inbound #%d (%s) — add the client to that inbound first", client.Email, clientID, inboundID, ib.Remark)
}

func (s *Service) ListSocks5() ([]XRSocks5RelayView, error) {
	var rows []XRSocks5Relay
	if err := s.DB.Order("id asc").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]XRSocks5RelayView, len(rows))
	for i := range rows {
		out[i] = rows[i].ToView()
	}
	return out, nil
}

func (s *Service) GetSocks5(id int) (*XRSocks5Relay, error) {
	var row XRSocks5Relay
	if err := s.DB.First(&row, id).Error; err != nil {
		return nil, err
	}
	return &row, nil
}

func (s *Service) AddSocks5(in *Socks5Input) (*XRSocks5Relay, error) {
	if err := s.validateSocks5References(in, 0); err != nil {
		return nil, err
	}
	row := &XRSocks5Relay{
		RelayID: in.RelayID, ClientID: in.ClientID, InboundID: in.InboundID,
		SocksIP:   strings.TrimSpace(in.SocksIP),
		SocksPort: in.SocksPort, Username: in.Username, Status: StatusPending,
	}
	if in.Password != "" {
		enc, err := EncryptSecret(in.Password)
		if err != nil {
			return nil, err
		}
		row.PasswordEncrypted = enc
	}
	if err := s.DB.Create(row).Error; err != nil {
		return nil, err
	}
	return row, nil
}

func (s *Service) UpdateSocks5(id int, in *Socks5Input) (*XRSocks5Relay, error) {
	if err := s.validateSocks5References(in, id); err != nil {
		return nil, err
	}
	row, err := s.GetSocks5(id)
	if err != nil {
		return nil, err
	}
	if row.Status == StatusDeployed {
		return nil, errors.New("SOCKS5 relay is deployed — cancel the deploy before changing it")
	}
	row.RelayID, row.ClientID, row.InboundID, row.SocksIP = in.RelayID, in.ClientID, in.InboundID, strings.TrimSpace(in.SocksIP)
	row.SocksPort, row.Username = in.SocksPort, in.Username
	if in.ClearPassword {
		row.PasswordEncrypted = ""
	}
	if in.Password != "" {
		enc, err := EncryptSecret(in.Password)
		if err != nil {
			return nil, err
		}
		row.PasswordEncrypted = enc
	}
	if err := s.DB.Save(row).Error; err != nil {
		return nil, err
	}
	return row, nil
}

func (s *Service) DeleteSocks5(id int) error {
	row, err := s.GetSocks5(id)
	if err != nil {
		return err
	}
	if row.Status == StatusDeployed {
		return errors.New("SOCKS5 relay is deployed — cancel the deploy before deleting it")
	}
	return s.DB.Delete(&XRSocks5Relay{}, id).Error
}

func (s *Service) loadSocks5Server(r *XRSocks5Relay) (relay *XRServer, err error) {
	relay, err = s.GetServer(r.RelayID)
	if err != nil {
		return nil, fmt.Errorf("relay server not found: %w", err)
	}
	if !relay.AuthConfigured() {
		return nil, fmt.Errorf("relay server %q has no credential configured", relay.Name)
	}
	return relay, nil
}

// DeploySocks5 deploys a SOCKS5 relay by Xray routing (option A). The
// stored client/inbound references are re-validated first, so a record
// whose client was later removed from the inbound fails here with a clear
// error instead of routing traffic nobody can use.
//
// Steps, in order — a failure at any step aborts and changes nothing
// after it:
//  1. the relay must be this panel host: only the panel host's Xray
//     can route this client+inbound, so a relay on another server is
//     refused with a clear error (known limitation, no silent gost
//     fallback);
//  2. resolve the client email + inbound tag (the routing rule keys);
//  3. probe the landing SOCKS5 from the relay (same test as the
//     "测试连接" button): unreachable, or a failed SOCKS5 handshake,
//     fails clearly and nothing is changed;
//  4. stop and delete any gost unit an earlier version left behind
//     (socks5-<id>.service) — the new flow needs no listener;
//  5. mark the row deployed and reload Xray: GetXrayConfig injects
//     the socks outbound + routing rule from the row, so from here the
//     client's traffic through that inbound leaves via the landing.
//     If the reload fails the row is rolled back to failed.
//
// The panel never touches the landing machine.
func (s *Service) DeploySocks5(ctx context.Context, id int) (*XRSocks5Relay, error) {
	row, err := s.GetSocks5(id)
	if err != nil {
		return nil, err
	}
	if err := s.validateSocks5References(&Socks5Input{
		RelayID: row.RelayID, ClientID: row.ClientID, InboundID: row.InboundID,
		SocksIP: row.SocksIP, SocksPort: row.SocksPort, Username: row.Username,
	}, row.Id); err != nil {
		return nil, err
	}
	relay, err := s.loadSocks5Server(row)
	if err != nil {
		return nil, err
	}
	if !isLocalServer(relay.Address) {
		return nil, fmt.Errorf("relay server %q (%s) is not this panel host — Xray-routed SOCKS5 only supports a relay on the panel host for now; pick the panel-host server as the relay", relay.Name, relay.Address)
	}
	email, inboundTag, _, err := s.resolveSocks5Route(row)
	if err != nil {
		return nil, err
	}
	probe, err := s.Deployer.TestSocks5(ctx, row, relay)
	if err != nil {
		return nil, err
	}
	gostLog, err := s.Deployer.CancelSocks5(ctx, row, relay)
	if err != nil {
		return nil, fmt.Errorf("remove leftover gost unit: %w", err)
	}
	row.Status = StatusDeployed
	row.DeployedAt = nowMilli()
	row.Log = truncateLog(fmt.Sprintf("=== probe: relay %s -> landing %s:%d ===\n%s\n=== leftover gost unit removed ===\n%s\n=== route: client %s via inbound %s -> socks outbound %s (exit %s) ===\n",
		relay.Address, strings.TrimSpace(row.SocksIP), row.SocksPort, probe.Message, gostLog, email, inboundTag, Socks5OutboundTag(row.Id), strings.TrimSpace(row.SocksIP)))
	if err := s.DB.Save(row).Error; err != nil {
		return nil, err
	}
	if err := s.reloadXrayForSocks5(row); err != nil {
		row.Status = StatusFailed
		row.Log = truncateLog(row.Log + "\n=== Xray reload failed ===\n" + err.Error() + "\n")
		_ = s.DB.Save(row).Error
		return row, err
	}
	return row, nil
}

// reloadXrayForSocks5 reloads the panel host's Xray after a SOCKS5
// deploy/cancel. A nil reloader is a wiring error, reported as such.
func (s *Service) reloadXrayForSocks5(row *XRSocks5Relay) error {
	if s.XrayReloader == nil {
		return fmt.Errorf("Xray reload is not wired (RegisterRoutes was not given a reloader) — SOCKS5 relay %d is recorded %s but its routing rule was not applied", row.Id, row.Status)
	}
	return s.XrayReloader()
}

// validateTestTarget checks only what a connectivity test needs: the
// relay server, the landing IP and the port. Client/inbound references
// are intentionally not required — the "测试连接" button sits in the
// create form and may be pressed before those are picked.
func (in *Socks5Input) validateTestTarget() error {
	if in.RelayID <= 0 {
		return errors.New("relayId is required")
	}
	if ip := strings.TrimSpace(in.SocksIP); ip == "" {
		return errors.New("socksIp is required — fill in the landing IP (the exit IP) by hand")
	} else if net.ParseIP(ip) == nil {
		return fmt.Errorf("socksIp %q is not a valid IP address", ip)
	}
	if in.SocksPort < 1 || in.SocksPort > 65535 {
		return errors.New("socksPort must be 1-65535")
	}
	return nil
}

// TestSocks5 tests the landing SOCKS5 from the relay server over SSH:
// TCP connect latency plus (when python3 is available on the relay) a
// SOCKS5 greeting/auth handshake with the supplied credentials. It
// deploys nothing and creates no database row — the form values are
// tested as typed.
func (s *Service) TestSocks5(ctx context.Context, in *Socks5Input) (*Socks5TestResult, error) {
	if err := in.validateTestTarget(); err != nil {
		return nil, err
	}
	relay, err := s.GetServer(in.RelayID)
	if err != nil {
		return nil, fmt.Errorf("relay server not found: %w", err)
	}
	if !relay.AuthConfigured() {
		return nil, fmt.Errorf("relay server %q has no credential configured", relay.Name)
	}
	row := &XRSocks5Relay{
		RelayID:   in.RelayID,
		SocksIP:   strings.TrimSpace(in.SocksIP),
		SocksPort: in.SocksPort,
		Username:  in.Username,
	}
	if in.Password != "" {
		enc, err := EncryptSecret(in.Password)
		if err != nil {
			return nil, err
		}
		row.PasswordEncrypted = enc
	}
	return s.Deployer.TestSocks5(ctx, row, relay)
}

// CancelSocks5 removes a SOCKS5 relay: the row goes back to pending
// (so GetXrayConfig stops injecting its outbound + routing rule),
// Xray is reloaded to drop the rule, and any leftover gost unit on
// the relay is removed. The landing machine is never touched.
func (s *Service) CancelSocks5(ctx context.Context, id int) (*XRSocks5Relay, error) {
	row, err := s.GetSocks5(id)
	if err != nil {
		return nil, err
	}
	relay, err := s.loadSocks5Server(row)
	if err != nil {
		return nil, err
	}
	row.Status = StatusPending
	row.DeployedAt = 0
	if err := s.DB.Save(row).Error; err != nil {
		return nil, err
	}
	if err := s.reloadXrayForSocks5(row); err != nil {
		row.Status = StatusFailed
		row.Log = truncateLog("=== Xray reload failed, routing rule may still be active ===\n" + err.Error() + "\n")
		_ = s.DB.Save(row).Error
		return row, err
	}
	log, err := s.Deployer.CancelSocks5(ctx, row, relay)
	row.Log = truncateLog(fmt.Sprintf("=== route removed: socks outbound %s ===\n%s", Socks5OutboundTag(row.Id), log))
	if err != nil {
		row.Status = StatusFailed
		_ = s.DB.Save(row).Error
		return row, fmt.Errorf("remove leftover gost unit: %w", err)
	}
	_ = s.DB.Save(row).Error
	return row, nil
}

// --- Egresses (centralized-Xray exits) ---

// EgressInput is the write shape for an egress entry. ServerId is
// required; SocksPort defaults to 1080, Username to "egress", and an
// empty Password is generated (random alphanumeric, 20 chars).
type EgressInput struct {
	ServerId  int    `json:"serverId"`
	SocksPort int    `json:"socksPort"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	// ClearPassword removes the stored password.
	ClearPassword bool `json:"clearPassword"`
}

func (s *Service) ListEgresses() ([]XREgressView, error) {
	var rows []XREgress
	if err := s.DB.Order("id asc").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]XREgressView, 0, len(rows))
	for i := range rows {
		out = append(out, rows[i].ToView())
	}
	return out, nil
}

func (s *Service) GetEgress(id int) (*XREgress, error) {
	var row XREgress
	if err := s.DB.First(&row, id).Error; err != nil {
		return nil, err
	}
	return &row, nil
}

// validateEgressPort checks the SOCKS5 listen port for one egress:
// in range, not a system port on the server (panel 3500 /
// subscription 2096 / SSH / WireGuard), and not the listen port of
// any inbound (the egress listener binds the tunnel address, but a
// 0.0.0.0 listener on the same port — which every inbound is — would
// conflict with it).
func (s *Service) validateEgressPort(server *XRServer, port int, selfID int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("socksPort must be 1-65535")
	}
	if IsSystemReservedPort(server, port, DefaultWireGuardPort) {
		return fmt.Errorf("port %d is a system port on %q (panel 3500 / subscription 2096 / SSH / WireGuard) and cannot be an egress port", port, server.Name)
	}
	var ib model.Inbound
	if err := s.DB.Where("port = ?", port).First(&ib).Error; err == nil {
		return fmt.Errorf("port %d is already the listen port of inbound %d (%q) — pick another egress port", port, ib.Id, ib.Remark)
	} else if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	return nil
}

// inboundsUsingEgress lists the inbounds whose traffic exits through
// the given server's egress. Cancelling or deleting the egress while
// this list is non-empty would silently fall those inbounds back to
// a direct exit, so both operations refuse and name the inbounds.
func (s *Service) inboundsUsingEgress(serverID int) ([]model.Inbound, error) {
	var rows []model.Inbound
	if err := s.DB.Where("xr_egress_server_id = ?", serverID).Order("id asc").Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

func (s *Service) egressInUseError(server *XRServer, rows []model.Inbound) error {
	var names []string
	for _, ib := range rows {
		names = append(names, fmt.Sprintf("%d (%s)", ib.Id, ib.Remark))
	}
	return fmt.Errorf("egress on %q is still used by %d inbound(s): %s — move those inbounds to direct exit (or another egress) first", server.Name, len(rows), strings.Join(names, ", "))
}

func (s *Service) AddEgress(in *EgressInput) (*XREgress, error) {
	server, err := s.GetServer(in.ServerId)
	if err != nil {
		return nil, fmt.Errorf("server %d not found: %w", in.ServerId, err)
	}
	var existing XREgress
	if err := s.DB.Where("server_id = ?", in.ServerId).First(&existing).Error; err == nil {
		return nil, fmt.Errorf("server %q already has an egress (id %d) — one egress per server", server.Name, existing.Id)
	} else if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	port := in.SocksPort
	if port == 0 {
		port = DefaultEgressSocksPort
	}
	if err := s.validateEgressPort(server, port, 0); err != nil {
		return nil, err
	}
	username := strings.TrimSpace(in.Username)
	if username == "" {
		username = DefaultEgressUsername
	}
	password := in.Password
	if password == "" {
		password = random.Seq(20)
	}
	enc, err := EncryptSecret(password)
	if err != nil {
		return nil, err
	}
	row := &XREgress{
		ServerId: server.Id, SocksPort: port, Username: username,
		PasswordEncrypted: enc, Status: StatusPending,
	}
	if err := s.DB.Create(row).Error; err != nil {
		return nil, err
	}
	return row, nil
}

func (s *Service) UpdateEgress(id int, in *EgressInput) (*XREgress, error) {
	row, err := s.GetEgress(id)
	if err != nil {
		return nil, err
	}
	if row.Status == StatusDeployed {
		return nil, errors.New("egress is deployed — cancel the deploy before changing it")
	}
	server, err := s.GetServer(row.ServerId)
	if err != nil {
		return nil, err
	}
	port := in.SocksPort
	if port == 0 {
		port = row.SocksPort
	}
	if err := s.validateEgressPort(server, port, id); err != nil {
		return nil, err
	}
	username := strings.TrimSpace(in.Username)
	if username == "" {
		username = row.Username
	}
	row.SocksPort, row.Username = port, username
	if in.ClearPassword {
		row.PasswordEncrypted = ""
	}
	if in.Password != "" {
		enc, err := EncryptSecret(in.Password)
		if err != nil {
			return nil, err
		}
		row.PasswordEncrypted = enc
	}
	if err := s.DB.Save(row).Error; err != nil {
		return nil, err
	}
	return row, nil
}

func (s *Service) DeleteEgress(id int) error {
	row, err := s.GetEgress(id)
	if err != nil {
		return err
	}
	if row.Status == StatusDeployed {
		return errors.New("egress is deployed — cancel the deploy before deleting it")
	}
	server, err := s.GetServer(row.ServerId)
	if err != nil {
		return err
	}
	if used, err := s.inboundsUsingEgress(row.ServerId); err != nil {
		return err
	} else if len(used) > 0 {
		return s.egressInUseError(server, used)
	}
	return s.DB.Delete(&XREgress{}, id).Error
}

// DeployEgress deploys the gost SOCKS5 forwarder on the egress
// server over SSH, then probes it from the panel host through the
// tunnel. Preconditions (checked before anything is written): the
// server has SSH credentials, and a deployed binding connects this
// panel host to the server — without the tunnel the forwarder is
// unreachable. A failed probe marks the row failed with the full log
// and returns the error; the unit may still be running on the target
// (redeploy or TestEgress after fixing the cause). On success the
// row is deployed and the panel host's Xray is reloaded so any
// inbound already pointing at this egress picks the new outbound
// up; a reload failure is reported alongside the deployed row (the
// egress itself works — the rule appears on the next reload).
func (s *Service) DeployEgress(ctx context.Context, id int) (*XREgress, error) {
	row, err := s.GetEgress(id)
	if err != nil {
		return nil, err
	}
	server, err := s.GetServer(row.ServerId)
	if err != nil {
		return nil, fmt.Errorf("egress server not found: %w", err)
	}
	if !server.AuthConfigured() {
		return nil, fmt.Errorf("server %q has no credential configured", server.Name)
	}
	binding, err := s.findDeployedBindingForLanding(row.ServerId)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("no deployed binding from this panel host to %q — deploy the whole-server binding first, then deploy the egress", server.Name)
		}
		return nil, err
	}
	tp, err := s.resolveBindingTunnel(binding)
	if err != nil {
		return nil, fmt.Errorf("cannot resolve the tunnel for the binding to %q: %w", server.Name, err)
	}
	dialIP := tp.LandingIP
	password, err := DecryptSecret(row.PasswordEncrypted)
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt egress password: %w", err)
	}
	log, runErr := s.Deployer.SSH.Run(ctx, server, egressDeployScript(row, password, dialIP, tp))
	row.Log = truncateLog(log)
	if runErr != nil {
		row.Status = StatusFailed
		_ = s.DB.Save(row).Error
		return row, fmt.Errorf("egress deploy on %q failed: %w", server.Name, runErr)
	}
	if !strings.Contains(log, "EGRESS_ACTIVE") {
		row.Status = StatusFailed
		_ = s.DB.Save(row).Error
		return row, fmt.Errorf("egress deploy on %q did not report EGRESS_ACTIVE — the unit may not be running; check the deploy log", server.Name)
	}
	// The unit is up — now prove the panel host can actually reach
	// it through the tunnel before marking it deployed.
	probe, probeErr := s.testEgressLocal(ctx, row)
	if probeErr != nil {
		row.Status = StatusFailed
		row.Log = truncateLog(row.Log + "\n=== probe failed ===\n" + probeErr.Error() + "\n")
		_ = s.DB.Save(row).Error
		return row, fmt.Errorf("egress on %q deployed but the probe from the panel host failed — the tunnel or the forwarder is not reachable: %w", server.Name, probeErr)
	}
	row.Status = StatusDeployed
	row.DeployedAt = nowMilli()
	row.Log = truncateLog(fmt.Sprintf("=== deploy on %q ===\n%s\n=== probe from the panel host ===\n%s\n=== egress: gost SOCKS5 on %s:%d (tunnel address), outbound %s ===\n",
		server.Name, log, probe.Message, dialIP, row.SocksPort, EgressOutboundTag(row.ServerId)))
	if err := s.DB.Save(row).Error; err != nil {
		return nil, err
	}
	if s.XrayReloader == nil {
		return row, fmt.Errorf("egress on %q is deployed and probed OK, but the Xray reload is not wired — the outbound appears on the next reload", server.Name)
	}
	if err := s.XrayReloader(); err != nil {
		return row, fmt.Errorf("egress on %q is deployed and probed OK, but the Xray reload failed: %w", server.Name, err)
	}
	return row, nil
}

// TestEgress probes one egress from the panel host through the
// tunnel (TCP latency + SOCKS5 handshake when python3 is available
// on the panel host). It deploys nothing. A failed probe means the
// tunnel is down, the egress unit is not running, or the port is
// wrong — the error says which stage failed.
func (s *Service) TestEgress(ctx context.Context, id int) (*Socks5TestResult, error) {
	row, err := s.GetEgress(id)
	if err != nil {
		return nil, err
	}
	return s.testEgressLocal(ctx, row)
}

// CancelEgress removes an egress: it refuses while any inbound still
// exits through this server (that would silently fall back to a
// direct exit), then marks the row pending, reloads Xray so the
// outbound + rules drop out of the local config, and removes the
// gost unit from the server. The binding and the tunnel are untouched.
func (s *Service) CancelEgress(ctx context.Context, id int) (*XREgress, error) {
	row, err := s.GetEgress(id)
	if err != nil {
		return nil, err
	}
	server, err := s.GetServer(row.ServerId)
	if err != nil {
		return nil, fmt.Errorf("egress server not found: %w", err)
	}
	if used, err := s.inboundsUsingEgress(row.ServerId); err != nil {
		return nil, err
	} else if len(used) > 0 {
		return nil, s.egressInUseError(server, used)
	}
	row.Status = StatusPending
	row.DeployedAt = 0
	if err := s.DB.Save(row).Error; err != nil {
		return nil, err
	}
	if s.XrayReloader == nil {
		row.Status = StatusFailed
		row.Log = truncateLog("=== Xray reload failed: reloader is not wired ===\n")
		_ = s.DB.Save(row).Error
		return row, fmt.Errorf("Xray reload is not wired (RegisterRoutes was not given a reloader) — egress %d is recorded pending but its routing rule was not removed", row.Id)
	}
	if err := s.XrayReloader(); err != nil {
		row.Status = StatusFailed
		row.Log = truncateLog("=== Xray reload failed, routing rule may still be active ===\n" + err.Error() + "\n")
		_ = s.DB.Save(row).Error
		return row, err
	}
	log, err := s.Deployer.SSH.Run(ctx, server, egressCancelScript(row))
	row.Log = truncateLog(fmt.Sprintf("=== egress removed: socks outbound %s ===\n%s", EgressOutboundTag(row.ServerId), log))
	if err != nil {
		row.Status = StatusFailed
		_ = s.DB.Save(row).Error
		return row, fmt.Errorf("remove egress unit on %q: %w", server.Name, err)
	}
	_ = s.DB.Save(row).Error
	return row, nil
}

// --- Nginx proxies ---

// NginxProxyInput is the write shape for an Nginx proxy entry.
type NginxProxyInput struct {
	ServerID        int    `json:"serverId"`
	Name            string `json:"name"`
	Domain          string `json:"domain"`
	ListenPort      int    `json:"listenPort"`
	UpstreamAddress string `json:"upstreamAddress"`
	UpstreamPort    int    `json:"upstreamPort"`
	EnableTLS       *bool  `json:"enableTls"`
	CertPath        string `json:"certPath"`
	KeyPath         string `json:"keyPath"`
}

func (in *NginxProxyInput) validate() error {
	if strings.TrimSpace(in.Name) == "" {
		return errors.New("name is required")
	}
	if strings.TrimSpace(in.Domain) == "" {
		return errors.New("domain is required")
	}
	if strings.TrimSpace(in.UpstreamAddress) == "" {
		return errors.New("upstreamAddress is required")
	}
	if in.UpstreamPort < 1 || in.UpstreamPort > 65535 {
		return errors.New("upstreamPort must be 1-65535")
	}
	if in.ListenPort < 0 || in.ListenPort > 65535 {
		return errors.New("listenPort must be 1-65535")
	}
	return nil
}

func (s *Service) ListNginxProxies() ([]XRNginxProxy, error) {
	var rows []XRNginxProxy
	if err := s.DB.Order("id asc").Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

func (s *Service) GetNginxProxy(id int) (*XRNginxProxy, error) {
	var row XRNginxProxy
	if err := s.DB.First(&row, id).Error; err != nil {
		return nil, err
	}
	return &row, nil
}

func (s *Service) AddNginxProxy(in *NginxProxyInput) (*XRNginxProxy, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	row := &XRNginxProxy{
		ServerID: in.ServerID, Name: strings.TrimSpace(in.Name),
		Domain: strings.TrimSpace(in.Domain), ListenPort: 443,
		UpstreamAddress: strings.TrimSpace(in.UpstreamAddress), UpstreamPort: in.UpstreamPort,
		EnableTLS: true, CertPath: in.CertPath, KeyPath: in.KeyPath, Status: StatusPending,
	}
	if in.ListenPort > 0 {
		row.ListenPort = in.ListenPort
	}
	if in.EnableTLS != nil {
		row.EnableTLS = *in.EnableTLS
	}
	if err := s.DB.Create(row).Error; err != nil {
		return nil, err
	}
	return row, nil
}

func (s *Service) UpdateNginxProxy(id int, in *NginxProxyInput) (*XRNginxProxy, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	row, err := s.GetNginxProxy(id)
	if err != nil {
		return nil, err
	}
	if row.Status == StatusDeployed {
		return nil, errors.New("proxy is deployed — cancel the deploy before changing it")
	}
	row.ServerID, row.Name, row.Domain = in.ServerID, strings.TrimSpace(in.Name), strings.TrimSpace(in.Domain)
	row.UpstreamAddress, row.UpstreamPort = strings.TrimSpace(in.UpstreamAddress), in.UpstreamPort
	row.CertPath, row.KeyPath = in.CertPath, in.KeyPath
	if in.ListenPort > 0 {
		row.ListenPort = in.ListenPort
	}
	if in.EnableTLS != nil {
		row.EnableTLS = *in.EnableTLS
	}
	if err := s.DB.Save(row).Error; err != nil {
		return nil, err
	}
	return row, nil
}

func (s *Service) DeleteNginxProxy(id int) error {
	row, err := s.GetNginxProxy(id)
	if err != nil {
		return err
	}
	if row.Status == StatusDeployed {
		return errors.New("proxy is deployed — cancel the deploy before deleting it")
	}
	return s.DB.Delete(&XRNginxProxy{}, id).Error
}

// DeployNginxProxy writes the site config and reloads Nginx (on the panel
// host when ServerID is 0, otherwise over SSH to that server).
func (s *Service) DeployNginxProxy(ctx context.Context, id int) (*XRNginxProxy, error) {
	row, err := s.GetNginxProxy(id)
	if err != nil {
		return nil, err
	}
	var server *XRServer
	if row.ServerID > 0 {
		server, err = s.GetServer(row.ServerID)
		if err != nil {
			return nil, fmt.Errorf("proxy server not found: %w", err)
		}
		if !server.AuthConfigured() {
			return nil, fmt.Errorf("server %q has no credential configured", server.Name)
		}
	}
	log, err := s.Deployer.DeployNginxProxy(ctx, row, server)
	row.Log = truncateLog(log)
	if err != nil {
		row.Status = StatusFailed
		_ = s.DB.Save(row).Error
		return row, err
	}
	row.Status = StatusDeployed
	row.DeployedAt = nowMilli()
	_ = s.DB.Save(row).Error
	return row, nil
}

// CancelNginxProxy removes the site config and reloads Nginx.
func (s *Service) CancelNginxProxy(ctx context.Context, id int) (*XRNginxProxy, error) {
	row, err := s.GetNginxProxy(id)
	if err != nil {
		return nil, err
	}
	var server *XRServer
	if row.ServerID > 0 {
		server, err = s.GetServer(row.ServerID)
		if err != nil {
			return nil, fmt.Errorf("proxy server not found: %w", err)
		}
		if !server.AuthConfigured() {
			return nil, fmt.Errorf("server %q has no credential configured", server.Name)
		}
	}
	log, err := s.Deployer.CancelNginxProxy(ctx, row, server)
	row.Log = truncateLog(log)
	if err != nil {
		row.Status = StatusFailed
		_ = s.DB.Save(row).Error
		return row, err
	}
	row.Status = StatusPending
	row.DeployedAt = 0
	_ = s.DB.Save(row).Error
	return row, nil
}
