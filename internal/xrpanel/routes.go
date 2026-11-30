package xrpanel

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/mhsanaei/3x-ui/v3/internal/web/entity"
)

// RegisterRoutes mounts the XRPanel relay API under
// <basePath>/panel/api/xrpanel. It is called from web.Server.initRouter
// with the same basePath group the panel itself uses.
//
// Auth middlewares are passed in by the caller (web.go builds them from
// the panel's session login check and CSRF middleware): this package
// must not import internal/web/session or internal/web/middleware, which
// would create an import cycle via internal/database (database imports
// this package for AutoMigrate). Only the service layer is constructed
// here; the database handle is passed in for the same reason.
//
// xrayReloader is the panel's Xray reload path (web.go passes
// XrayService.RestartXray, non-forcing so a deploy hot-applies the new
// outbound + routing rule instead of restarting the core). SOCKS5
// deploy/cancel need it because their outbound + rule live in the
// generated Xray config, not on a remote box; the same no-import-cycle
// reason forces it through as a callback instead of a direct call.
//
// Deploy calls run synchronously: the whole-server deploy is split into
// two short SSH steps (relay, then landing) so each stays well inside
// the panel's 30s write timeout.
func RegisterRoutes(g *gin.RouterGroup, db *gorm.DB, xrayReloader func() error, middlewares ...gin.HandlerFunc) {
	svc := NewService(db)
	svc.XrayReloader = xrayReloader
	h := &handler{svc: svc}

	xr := g.Group("/panel/api/xrpanel", middlewares...)

	servers := xr.Group("/servers")
	servers.GET("/list", h.listServers)
	servers.GET("/get/:id", h.getServer)
	servers.POST("/add", h.addServer)
	servers.POST("/update/:id", h.updateServer)
	servers.POST("/del/:id", h.deleteServer)
	servers.POST("/test/:id", h.testServer)
	servers.GET("/randomPort/:id", h.randomPort)
	// One-click server setup (no 3x-ui install required): BBR+fq and
	// standalone Xray+sing-box cores, per server row.
	servers.POST("/enable-bbr/:id", h.enableBBR)
	servers.POST("/install-cores/:id", h.installCores)

	bindings := xr.Group("/relay-bindings")
	bindings.GET("/list", h.listBindings)
	bindings.GET("/get/:id", h.getBinding)
	bindings.POST("/add", h.addBinding)
	bindings.POST("/update/:id", h.updateBinding)
	bindings.POST("/del/:id", h.deleteBinding)
	bindings.POST("/deploy/:id", h.deployBinding)
	bindings.POST("/cancel/:id", h.cancelBinding)
	// 更新绑定: re-applies the current reserved-port/DNAT rules for an
	// already-deployed binding (item 2) — no cancel-then-deploy.
	bindings.POST("/refresh/:id", h.refreshBinding)
	// Mode switch: whole-server relay <-> pure tunnel (centralized
	// Xray). Switching to tunnel is guarded server-side: no deployed
	// remote inbounds may remain for the landing.
	bindings.POST("/set-mode/:id", h.setBindingMode)

	// Egresses (centralized-Xray exits): one gost SOCKS5 forwarder
	// per server, bound to its tunnel address.
	egresses := xr.Group("/egresses")
	egresses.GET("/list", h.listEgresses)
	egresses.GET("/get/:id", h.getEgress)
	egresses.POST("/add", h.addEgress)
	egresses.POST("/update/:id", h.updateEgress)
	egresses.POST("/del/:id", h.deleteEgress)
	egresses.POST("/deploy/:id", h.deployEgress)
	egresses.POST("/cancel/:id", h.cancelEgress)
	egresses.POST("/test/:id", h.testEgress)

	// Migrations (centralized Xray): move a remote inbound back to
	// the panel host's Xray in place, roll it back, or clean up the
	// old remote unit after verification.
	migrations := xr.Group("/migrations")
	migrations.POST("/migrate-inbound/:inboundId", h.migrateInbound)
	migrations.POST("/rollback-inbound/:inboundId", h.rollbackInbound)
	migrations.POST("/cleanup-inbound/:serverId/:inboundId", h.cleanupMigratedInbound)

	rules := xr.Group("/relay-rules")
	rules.GET("/list", h.listRules)
	rules.GET("/get/:id", h.getRule)
	rules.POST("/add", h.addRule)
	rules.POST("/update/:id", h.updateRule)
	rules.POST("/del/:id", h.deleteRule)
	rules.POST("/deploy/:id", h.deployRule)
	rules.POST("/cancel/:id", h.cancelRule)

	socks := xr.Group("/socks5-relays")
	socks.GET("/list", h.listSocks5)
	socks.GET("/get/:id", h.getSocks5)
	socks.POST("/add", h.addSocks5)
	socks.POST("/update/:id", h.updateSocks5)
	socks.POST("/del/:id", h.deleteSocks5)
	socks.POST("/deploy/:id", h.deploySocks5)
	socks.POST("/cancel/:id", h.cancelSocks5)
	socks.POST("/test", h.testSocks5)

	proxies := xr.Group("/nginx-proxies")
	proxies.GET("/list", h.listNginxProxies)
	proxies.GET("/get/:id", h.getNginxProxy)
	proxies.POST("/add", h.addNginxProxy)
	proxies.POST("/update/:id", h.updateNginxProxy)
	proxies.POST("/del/:id", h.deleteNginxProxy)
	proxies.POST("/deploy/:id", h.deployNginxProxy)
	proxies.POST("/cancel/:id", h.cancelNginxProxy)

	// Subscription-replacement policy (single row, id 1).
	relayCfg := xr.Group("/relay-config")
	relayCfg.GET("/get", h.getRelayConfig)
	relayCfg.POST("/set", h.setRelayConfig)

	// Remote inbounds: an inbound whose core runs standalone on an
	// XRPanel server instead of the panel host's Xray.
	remote := xr.Group("/remote-inbounds")
	remote.GET("/list", h.listRemoteInbounds)
	remote.GET("/get/:inboundId", h.getRemoteInbound)
	remote.POST("/deploy", h.deployRemoteInbound)
	remote.POST("/cancel/:inboundId", h.cancelRemoteInbound)
	remote.GET("/randomPort/:serverId", h.randomInboundPort)
	remote.GET("/randomPresetPort/:presetId/:serverId", h.randomPresetPort)
	// Pre-deploy probe (item 3): binary + stale units, no deploy.
	remote.GET("/probe/:serverId", h.probeServer)
	remote.GET("/probe/:serverId/:core", h.probeServer)
	// Remove stale untracked xrpanel-inbound-* units on a server.
	remote.POST("/cleanup-stale/:serverId", h.cleanupStaleUnits)
}

type handler struct {
	svc *Service
}

func ok(c *gin.Context, obj any) {
	c.JSON(http.StatusOK, entity.Msg{Success: true, Obj: obj})
}

func fail(c *gin.Context, err error) {
	c.JSON(http.StatusOK, entity.Msg{Success: false, Msg: err.Error()})
}

func paramID(c *gin.Context) (int, error) {
	return strconv.Atoi(c.Param("id"))
}

func bindJSON(c *gin.Context, dst any) error {
	return c.ShouldBindJSON(dst)
}

// --- servers ---

func (h *handler) listServers(c *gin.Context) {
	list, err := h.svc.ListServers()
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, list)
}

func (h *handler) getServer(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.GetServer(id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row.ToView())
}

func (h *handler) addServer(c *gin.Context) {
	var in ServerInput
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.AddServer(&in)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row.ToView())
}

func (h *handler) updateServer(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	var in ServerInput
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.UpdateServer(id, &in)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row.ToView())
}

func (h *handler) deleteServer(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	if err := h.svc.DeleteServer(id); err != nil {
		fail(c, err)
		return
	}
	ok(c, nil)
}

func (h *handler) testServer(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	out, err := h.svc.TestServerSSH(c.Request.Context(), id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, out)
}

func (h *handler) randomPort(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	port, err := h.svc.RandomListenPort(id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, gin.H{"port": port})
}

func (h *handler) enableBBR(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	res, err := h.svc.EnableBBR(c.Request.Context(), id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, res)
}

func (h *handler) installCores(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	res, err := h.svc.InstallCores(c.Request.Context(), id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, res)
}

// --- relay bindings ---

func (h *handler) listBindings(c *gin.Context) {
	list, err := h.svc.ListBindings()
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, list)
}

func (h *handler) getBinding(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.GetBinding(id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

func (h *handler) addBinding(c *gin.Context) {
	var in BindingInput
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.AddBinding(&in)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

func (h *handler) updateBinding(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	var in BindingInput
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.UpdateBinding(id, &in)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

func (h *handler) deleteBinding(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	if err := h.svc.DeleteBinding(id); err != nil {
		fail(c, err)
		return
	}
	ok(c, nil)
}

func (h *handler) deployBinding(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.DeployBinding(c.Request.Context(), id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

func (h *handler) cancelBinding(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.CancelBinding(c.Request.Context(), id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

func (h *handler) refreshBinding(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.UpdateBindingDeploy(c.Request.Context(), id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

// setBindingMode switches a binding between whole-server relay and
// pure tunnel. Body: {"mode": "whole" | "tunnel"}.
func (h *handler) setBindingMode(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	var in struct {
		Mode string `json:"mode"`
	}
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.SetBindingMode(c.Request.Context(), id, in.Mode)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

// --- egresses ---

func (h *handler) listEgresses(c *gin.Context) {
	list, err := h.svc.ListEgresses()
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, list)
}

func (h *handler) getEgress(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.GetEgress(id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row.ToView())
}

func (h *handler) addEgress(c *gin.Context) {
	var in EgressInput
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.AddEgress(&in)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row.ToView())
}

func (h *handler) updateEgress(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	var in EgressInput
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.UpdateEgress(id, &in)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row.ToView())
}

func (h *handler) deleteEgress(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	if err := h.svc.DeleteEgress(id); err != nil {
		fail(c, err)
		return
	}
	ok(c, gin.H{"deleted": id})
}

func (h *handler) deployEgress(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.DeployEgress(c.Request.Context(), id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row.ToView())
}

func (h *handler) cancelEgress(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.CancelEgress(c.Request.Context(), id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row.ToView())
}

// testEgress probes one egress from the panel host through the
// tunnel — no deploy, no row change.
func (h *handler) testEgress(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	res, err := h.svc.TestEgress(c.Request.Context(), id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, res)
}

// --- migrations ---

// migrateInbound moves one remote inbound back to the panel host's
// Xray in place. Body: {"egressServerId": N}.
func (h *handler) migrateInbound(c *gin.Context) {
	inboundID, err := strconv.Atoi(c.Param("inboundId"))
	if err != nil {
		fail(c, err)
		return
	}
	var in struct {
		EgressServerID int `json:"egressServerId"`
	}
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	res, err := h.svc.MigrateInbound(c.Request.Context(), inboundID, in.EgressServerID)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, res)
}

func (h *handler) rollbackInbound(c *gin.Context) {
	inboundID, err := strconv.Atoi(c.Param("inboundId"))
	if err != nil {
		fail(c, err)
		return
	}
	res, err := h.svc.RollbackInbound(c.Request.Context(), inboundID)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, res)
}

func (h *handler) cleanupMigratedInbound(c *gin.Context) {
	serverID, err := strconv.Atoi(c.Param("serverId"))
	if err != nil {
		fail(c, err)
		return
	}
	inboundID, err := strconv.Atoi(c.Param("inboundId"))
	if err != nil {
		fail(c, err)
		return
	}
	res, err := h.svc.CleanupMigratedInbound(c.Request.Context(), serverID, inboundID)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, res)
}

// --- relay rules ---

func (h *handler) listRules(c *gin.Context) {
	list, err := h.svc.ListRules()
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, list)
}

func (h *handler) getRule(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.GetRule(id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

func (h *handler) addRule(c *gin.Context) {
	var in RuleInput
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.AddRule(&in)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

func (h *handler) updateRule(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	var in RuleInput
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.UpdateRule(id, &in)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

func (h *handler) deleteRule(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	if err := h.svc.DeleteRule(id); err != nil {
		fail(c, err)
		return
	}
	ok(c, nil)
}

func (h *handler) deployRule(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.DeployRule(c.Request.Context(), id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

func (h *handler) cancelRule(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.CancelRule(c.Request.Context(), id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

// --- SOCKS5 relays ---

func (h *handler) listSocks5(c *gin.Context) {
	list, err := h.svc.ListSocks5()
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, list)
}

func (h *handler) getSocks5(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.GetSocks5(id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row.ToView())
}

func (h *handler) addSocks5(c *gin.Context) {
	var in Socks5Input
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.AddSocks5(&in)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row.ToView())
}

func (h *handler) updateSocks5(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	var in Socks5Input
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.UpdateSocks5(id, &in)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row.ToView())
}

func (h *handler) deleteSocks5(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	if err := h.svc.DeleteSocks5(id); err != nil {
		fail(c, err)
		return
	}
	ok(c, nil)
}

func (h *handler) deploySocks5(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.DeploySocks5(c.Request.Context(), id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row.ToView())
}

func (h *handler) cancelSocks5(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.CancelSocks5(c.Request.Context(), id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row.ToView())
}

// testSocks5 tests the landing SOCKS5 from the relay server, using the
// form values as typed — no row is created and nothing is deployed.
func (h *handler) testSocks5(c *gin.Context) {
	var in Socks5Input
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	res, err := h.svc.TestSocks5(c.Request.Context(), &in)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, res)
}

// --- Nginx proxies ---

func (h *handler) listNginxProxies(c *gin.Context) {
	list, err := h.svc.ListNginxProxies()
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, list)
}

func (h *handler) getNginxProxy(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.GetNginxProxy(id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

func (h *handler) addNginxProxy(c *gin.Context) {
	var in NginxProxyInput
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.AddNginxProxy(&in)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

func (h *handler) updateNginxProxy(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	var in NginxProxyInput
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.UpdateNginxProxy(id, &in)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

func (h *handler) deleteNginxProxy(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	if err := h.svc.DeleteNginxProxy(id); err != nil {
		fail(c, err)
		return
	}
	ok(c, nil)
}

func (h *handler) deployNginxProxy(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.DeployNginxProxy(c.Request.Context(), id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

func (h *handler) cancelNginxProxy(c *gin.Context) {
	id, err := paramID(c)
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.CancelNginxProxy(c.Request.Context(), id)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

// --- subscription-replacement policy ---

func (h *handler) getRelayConfig(c *gin.Context) {
	row, err := h.svc.GetRelayConfig()
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

func (h *handler) setRelayConfig(c *gin.Context) {
	var in RelayConfigInput
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.SetRelayConfig(&in)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

// --- remote inbounds ---

func (h *handler) listRemoteInbounds(c *gin.Context) {
	list, err := h.svc.ListRemoteInbounds()
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, list)
}

func (h *handler) getRemoteInbound(c *gin.Context) {
	inboundID, err := strconv.Atoi(c.Param("inboundId"))
	if err != nil {
		fail(c, err)
		return
	}
	row, err := h.svc.GetRemoteInbound(inboundID)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

type remoteInboundDeployInput struct {
	InboundID int `json:"inboundId"`
	ServerID  int `json:"serverId"`
}

func (h *handler) deployRemoteInbound(c *gin.Context) {
	var in remoteInboundDeployInput
	if err := bindJSON(c, &in); err != nil {
		fail(c, err)
		return
	}
	if in.InboundID <= 0 || in.ServerID <= 0 {
		fail(c, fmt.Errorf("inboundId and serverId are required"))
		return
	}
	row, err := h.svc.DeployRemoteInbound(c.Request.Context(), in.InboundID, in.ServerID)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, row)
}

func (h *handler) cancelRemoteInbound(c *gin.Context) {
	inboundID, err := strconv.Atoi(c.Param("inboundId"))
	if err != nil {
		fail(c, err)
		return
	}
	if err := h.svc.CancelRemoteInbound(c.Request.Context(), inboundID); err != nil {
		fail(c, err)
		return
	}
	ok(c, nil)
}

func (h *handler) probeServer(c *gin.Context) {
	serverID, err := strconv.Atoi(c.Param("serverId"))
	if err != nil {
		fail(c, err)
		return
	}
	core := Core(c.Param("core"))
	if core != CoreSingBox {
		core = CoreXray
	}
	res, err := h.svc.ProbeTarget(c.Request.Context(), serverID, core)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, res)
}

func (h *handler) cleanupStaleUnits(c *gin.Context) {
	serverID, err := strconv.Atoi(c.Param("serverId"))
	if err != nil {
		fail(c, err)
		return
	}
	removed, err := h.svc.CleanupStaleRemoteUnits(c.Request.Context(), serverID)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, gin.H{"removed": removed})
}

func (h *handler) randomInboundPort(c *gin.Context) {
	serverID, err := strconv.Atoi(c.Param("serverId"))
	if err != nil {
		fail(c, err)
		return
	}
	port, err := h.svc.RandomInboundPort(serverID)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, gin.H{"port": port})
}

func (h *handler) randomPresetPort(c *gin.Context) {
	presetID := c.Param("presetId")
	serverID, err := strconv.Atoi(c.Param("serverId"))
	if err != nil {
		fail(c, err)
		return
	}
	port, err := h.svc.RandomPresetPort(presetID, serverID)
	if err != nil {
		fail(c, err)
		return
	}
	ok(c, gin.H{"port": port})
}
