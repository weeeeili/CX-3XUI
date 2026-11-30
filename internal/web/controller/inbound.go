package controller

import (
	"encoding/json"
	"log"
	"net"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/amneziawgkern"
	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
	"github.com/mhsanaei/3x-ui/v3/internal/util/wirecodec"
	"github.com/mhsanaei/3x-ui/v3/internal/web/middleware"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
	"github.com/mhsanaei/3x-ui/v3/internal/web/session"
	"github.com/mhsanaei/3x-ui/v3/internal/web/websocket"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
	"github.com/mhsanaei/3x-ui/v3/internal/xrpanel"

	"errors"
	"fmt"
	"github.com/gin-gonic/gin"
)

// InboundController handles HTTP requests related to Xray inbounds management.
type InboundController struct {
	inboundService  service.InboundService
	clientService   service.ClientService
	xrayService     service.XrayService
	fallbackService service.FallbackService
}

// NewInboundController creates a new InboundController and sets up its routes.
func NewInboundController(g *gin.RouterGroup) *InboundController {
	a := &InboundController{}
	a.initRouter(g)
	return a
}

// broadcastInboundsUpdateClientLimit is the threshold past which we skip the
// full-list push over WebSocket and signal the frontend to re-fetch via REST.
// Mirrors the same heuristic used by the periodic traffic job.
const broadcastInboundsUpdateClientLimit = 5000

// broadcastInboundsUpdate fetches and broadcasts the inbound list for userId.
// At scale (10k+ clients) the marshaled JSON exceeds the WS payload ceiling,
// so we send an invalidate signal instead — frontend re-fetches via REST.
// Skipped entirely when no WebSocket clients are connected.
func (a *InboundController) broadcastInboundsUpdate(userId int) {
	if !websocket.HasClients() {
		return
	}
	inbounds, err := a.inboundService.GetInbounds(userId)
	if err != nil {
		return
	}
	totalClients := 0
	for _, ib := range inbounds {
		totalClients += len(ib.ClientStats)
	}
	if totalClients > broadcastInboundsUpdateClientLimit {
		websocket.BroadcastInvalidate(websocket.MessageTypeInbounds)
		return
	}
	websocket.BroadcastInbounds(inbounds)
}

// inboundServiceFor tells the service whether this request is a master's
// node-sync push, so the node stores the row instead of re-judging it.
func (a *InboundController) inboundServiceFor(c *gin.Context) *service.InboundService {
	svc := a.inboundService
	scopeValue, _ := c.Get("api_token_scope")
	scope, _ := scopeValue.(string)
	// A master enrolled with an admin token (the -getApiToken default) has no
	// node-sync scope, so it marks every request it sends instead.
	svc.FromNodeSync = model.IsNodeSyncApiScope(scope) || c.GetHeader(wirecodec.MasterPushHeader) != ""
	return &svc
}

// initRouter initializes the routes for inbound-related operations.
func (a *InboundController) initRouter(g *gin.RouterGroup) {
	g.GET("/list", a.getInbounds)
	g.GET("/list/slim", a.getInboundsSlim)
	g.GET("/options", a.getInboundOptions)
	g.GET("/allLinks", a.getAllInboundLinks)
	g.GET("/get/:id", a.getInbound)
	g.GET("/:id/fallbacks", a.getFallbacks)
	g.GET("/amneziawgKernelReadiness", a.getAmneziaWGKernelReadiness)

	g.POST("/add", a.addInbound)
	g.POST("/del/:id", a.delInbound)
	g.POST("/bulkDel", a.bulkDelInbounds)
	g.POST("/update/:id", a.updateInbound)
	g.POST("/setEnable/:id", a.setInboundEnable)
	g.POST("/:id/subSortIndex", a.setInboundSubSortIndex)
	g.POST("/:id/resetTraffic", a.resetInboundTraffic)
	g.POST("/:id/delAllClients", a.delAllInboundClients)
	g.POST("/resetAllTraffics", a.resetAllTraffics)
	g.POST("/import", a.importInbound)
	g.POST("/:id/fallbacks", a.setFallbacks)
	g.POST("/pushClientTraffics", a.pushClientTraffics)
}

// getInbounds retrieves the list of inbounds for the logged-in user.
func (a *InboundController) getInbounds(c *gin.Context) {
	user := session.GetLoginUser(c)
	inbounds, err := a.inboundService.GetInbounds(user.Id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.obtain"), err)
		return
	}
	jsonObj(c, inbounds, nil)
}

// getInboundsSlim is the list-page variant that strips full client
// payloads from settings.clients[]. Detail-view flows still use /get/:id.
func (a *InboundController) getInboundsSlim(c *gin.Context) {
	user := session.GetLoginUser(c)
	inbounds, err := a.inboundService.GetInboundsSlim(user.Id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.obtain"), err)
		return
	}
	jsonObj(c, inbounds, nil)
}

// getAllInboundLinks returns every inbound's share links across all clients,
// rendered through the same subscription engine the client pages use so the
// remark template (name-only display part) is applied consistently.
func (a *InboundController) getAllInboundLinks(c *gin.Context) {
	user := session.GetLoginUser(c)
	links, err := a.inboundService.GetAllInboundLinks(resolveHost(c), user.Id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.obtain"), err)
		return
	}
	jsonObj(c, links, nil)
}

// getInboundOptions returns a lightweight projection of the user's inbounds
// (id, remark, protocol, port, tlsFlowCapable) for pickers in the clients UI.
// Avoids shipping per-client settings and traffic stats just to fill a dropdown.
func (a *InboundController) getInboundOptions(c *gin.Context) {
	user := session.GetLoginUser(c)
	options, err := a.inboundService.GetInboundOptions(user.Id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.obtain"), err)
		return
	}
	jsonObj(c, options, nil)
}

// getAmneziaWGKernelReadiness reports whether this host can run an AmneziaWG
// inbound on the kernel module, so the form can disable the toggle and say why.
func (a *InboundController) getAmneziaWGKernelReadiness(c *gin.Context) {
	jsonObj(c, amneziawgkern.HostReadiness(), nil)
}

// getInbound retrieves a specific inbound by its ID.
func (a *InboundController) getInbound(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "get"), err)
		return
	}
	inbound, err := a.inboundService.GetInboundDetail(id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.obtain"), err)
		return
	}
	jsonObj(c, inbound, nil)
}

// addInbound creates a new inbound configuration.
//
// XRPanel remote deploy: when the form picked an XRPanel server
// (xrTargetServerId > 0), the inbound row is saved in the panel DB but
// is NOT pushed to the panel host's Xray. Instead its share address is
// set to the target server (so generated links point at the server that
// actually serves it) and the config is SSH-deployed to that server as
// a standalone core unit. Deploy is deliberately NOT fused to creation:
// the operator's order is inbound first, client second, deploy last.
// A remote inbound with no clients yet is kept as an undeployed row
// (its target is remembered in a pending xr_remote_inbounds row) and a
// deploy failure never deletes the inbound — the failure is recorded
// so the inbound list can offer a retry. It never silently falls back
// to the panel host.
func (a *InboundController) addInbound(c *gin.Context) {
	inbound, ok := middleware.BindAndValidate[model.Inbound](c)
	if !ok {
		return
	}
	user := session.GetLoginUser(c)
	inbound.UserId = user.Id
	// Treat NodeID=0 as "no node" — gin's *int form binding can land on
	// 0 when the field is absent or empty, and 0 is never a valid Node
	// row id. Without this normalization the runtime layer would try to
	// load Node id=0 and surface "record not found".
	if inbound.NodeID != nil && *inbound.NodeID == 0 {
		inbound.NodeID = nil
	}

	targetServerID := inbound.XRTargetServerID
	var xrSvc *xrpanel.Service
	if targetServerID > 0 {
		xrSvc = xrpanel.NewService(database.GetDB())
		target, terr := xrSvc.GetServer(targetServerID)
		if terr != nil {
			jsonMsg(c, I18nWeb(c, "somethingWentWrong"), terr)
			return
		}
		if !target.AuthConfigured() {
			jsonMsg(c, I18nWeb(c, "somethingWentWrong"), fmt.Errorf("XRPanel server %q has no credential configured", target.Name))
			return
		}
		// Fail fast on a remote port conflict before creating the row,
		// so a bad target never leaves an orphan inbound behind.
		if perr := xrSvc.CheckRemoteInboundPort(targetServerID, inbound.Port, 0); perr != nil {
			jsonMsg(c, I18nWeb(c, "somethingWentWrong"), perr)
			return
		}
		inbound.ShareAddrStrategy = "custom"
		inbound.ShareAddr = target.Address
	}

	svc := a.inboundServiceFor(c)
	if targetServerID > 0 {
		svc.SkipLocalRuntime = true
	}
	if targetServerID == 0 {
		// Item 1, local path: a new local inbound's port is reserved
		// on every deployed binding's relay before the row is
		// created, so the whole-server DNAT never forwards the new
		// node's own traffic to the landing. Fail fast here — a
		// system port (3500/2096/SSH/WireGuard) is rejected with a
		// clear error instead of a broken node.
		if err := xrpanel.NewService(database.GetDB()).ReserveInboundPortOnDeployedRelays(inbound.Port); err != nil {
			jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
			return
		}
	}
	inbound, needRestart, err := svc.AddInbound(inbound)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	// XRPanel remote deploy is decoupled from creation (the operator's
	// order is inbound first, client second, deploy last):
	//   - no clients yet: skip the deploy, keep the row, remember the
	//     target in a pending tracking row, and say so — no error,
	//     no rollback;
	//   - clients present: deploy as before, but a failure keeps the
	//     row (it is recorded as failed so the inbound list can offer
	//     a retry) instead of deleting the just-created inbound.
	createMsg := I18nWeb(c, "pages.inbounds.toasts.inboundCreateSuccess")
	if targetServerID > 0 {
		hasClients, cerr := xrSvc.RemoteDeployHasClients(inbound.Id)
		switch {
		case cerr != nil:
			// Cannot verify the clients; do not deploy, keep the row
			// and remember the target so it can be deployed later.
			_ = xrSvc.RecordRemoteInboundStatus(inbound.Id, targetServerID, xrpanel.StatusPending, cerr.Error())
			createMsg = I18nWeb(c, "pages.inbounds.toasts.inboundCreatePendingClients")
		case !hasClients:
			_ = xrSvc.RecordRemoteInboundStatus(inbound.Id, targetServerID, xrpanel.StatusPending, "")
			createMsg = I18nWeb(c, "pages.inbounds.toasts.inboundCreatePendingClients")
		default:
			if _, derr := xrSvc.DeployRemoteInbound(c.Request.Context(), inbound.Id, targetServerID); derr != nil {
				_ = xrSvc.RecordRemoteInboundStatus(inbound.Id, targetServerID, xrpanel.StatusFailed, derr.Error())
				createMsg = I18nWeb(c, "pages.inbounds.toasts.inboundCreateDeployFailed") + " (" + derr.Error() + ")"
			}
		}
	}
	if targetServerID == 0 {
		// A new local inbound's port was reserved on the deployed
		// bindings' relays above, but the live DNAT rules on a
		// relay only pick the new reserved port up when the binding
		// is re-deployed. Refresh the affected bindings
		// automatically in the background (debounced); the manual
		// "更新绑定" button stays. Remote inbounds
		// (targetServerID > 0) are not affected: their traffic must
		// DNAT through the relay to the target, so no refresh is
		// needed for them.
		xrpanel.ScheduleBindingRefreshAfterLocalInbound(database.GetDB())
	}
	jsonMsgObj(c, createMsg, inbound, nil)
	if needRestart {
		a.xrayService.SetToNeedRestart()
	}
	a.broadcastInboundsUpdate(user.Id)
	notifyClientsChanged()
}

// errXRRemoteInboundDeployed guards edits to an inbound whose core is
// running standalone on a remote XRPanel server.
var errXRRemoteInboundDeployed = errors.New("inbound is deployed on a remote XRPanel server — cancel the remote deploy in XRPanel before editing it")

// delInbound deletes an inbound configuration by its ID.
func (a *InboundController) delInbound(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.inboundDeleteSuccess"), err)
		return
	}
	xrSvc := xrpanel.NewService(database.GetDB())
	// Capture the port and the remote target before anything is
	// deleted: CancelRemoteInbound drops the tracking row (and with it
	// the target server id), and DelInbound drops the inbound row.
	port := 0
	remoteTargetID := 0
	if ib, gerr := a.inboundService.GetInbound(id); gerr == nil {
		port = ib.Port
	}
	if row, rerr := xrSvc.GetRemoteInbound(id); rerr == nil {
		remoteTargetID = row.ServerId
	}
	// Item (b): a remotely deployed inbound's unit + config must be
	// removed from the target server first — deleting the panel row
	// alone leaves a stale unit running (the 2026-11-28 case, where
	// three stale units accumulated on greencloud). If the cancel
	// fails the panel row is kept, so the operator can retry instead
	// of orphaning a live unit.
	if err := xrSvc.CancelRemoteInbound(c.Request.Context(), id); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	needRestart, err := a.inboundService.DelInbound(id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	// The inbound is gone: release its port from the reserved lists
	// (mirroring how creation reserved it) and refresh the bindings
	// so the live DNAT rules pick the change up, exactly like the
	// creation path does.
	a.releaseDeletedInboundPort(id, port, remoteTargetID)
	xrpanel.ScheduleBindingRefreshAfterLocalInbound(database.GetDB())
	jsonMsgObj(c, I18nWeb(c, "pages.inbounds.toasts.inboundDeleteSuccess"), id, nil)
	if needRestart {
		a.xrayService.SetToNeedRestart()
	}
	user := session.GetLoginUser(c)
	a.broadcastInboundsUpdate(user.Id)
	notifyClientsChanged()
}

type bulkDelInboundsRequest struct {
	Ids []int `json:"ids"`
}

// releaseDeletedInboundPort releases a deleted inbound's port from the
// reserved lists. It is best-effort and only logs: the inbound row is
// already gone, so a release error must not surface as a delete error.
func (a *InboundController) releaseDeletedInboundPort(inboundID, port, remoteTargetID int) {
	if port <= 0 {
		return
	}
	if _, err := xrpanel.NewService(database.GetDB()).ReleaseDeletedInboundPort(inboundID, port, remoteTargetID); err != nil {
		log.Printf("xrpanel: release port %d after deleting inbound %d: %v", port, inboundID, err)
	}
}

// bulkDelInbounds deletes several inbounds in one call. Failures are
// reported per id and the rest still proceed; xray restarts at most once.
func (a *InboundController) bulkDelInbounds(c *gin.Context) {
	var req bulkDelInboundsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	// Item (b), bulk path: cancel each remote deploy first; an id
	// whose cancel fails is skipped with its reason and the rest
	// still proceed.
	xrSvc := xrpanel.NewService(database.GetDB())
	// Capture each inbound's port and remote target before the cancel
	// loop drops the tracking rows (see delInbound).
	ports := make(map[int]int, len(req.Ids))
	targets := make(map[int]int, len(req.Ids))
	for _, id := range req.Ids {
		if ib, gerr := a.inboundService.GetInbound(id); gerr == nil {
			ports[id] = ib.Port
		}
		if row, rerr := xrSvc.GetRemoteInbound(id); rerr == nil {
			targets[id] = row.ServerId
		}
	}
	skipped := []service.BulkDelInboundReport{}
	ids := make([]int, 0, len(req.Ids))
	for _, id := range req.Ids {
		if err := xrSvc.CancelRemoteInbound(c.Request.Context(), id); err != nil {
			skipped = append(skipped, service.BulkDelInboundReport{Id: id, Reason: err.Error()})
			continue
		}
		ids = append(ids, id)
	}
	result, needRestart, err := a.inboundService.DelInbounds(ids)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	result.Skipped = append(skipped, result.Skipped...)
	// Release the actually-deleted inbounds' ports and refresh the
	// bindings once for the whole batch (the scheduler debounces).
	if result.Deleted > 0 {
		skippedIDs := make(map[int]bool, len(result.Skipped))
		for _, s := range result.Skipped {
			skippedIDs[s.Id] = true
		}
		for _, id := range ids {
			if skippedIDs[id] {
				continue
			}
			a.releaseDeletedInboundPort(id, ports[id], targets[id])
		}
		xrpanel.ScheduleBindingRefreshAfterLocalInbound(database.GetDB())
	}
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, result, nil)
	if needRestart {
		a.xrayService.SetToNeedRestart()
	}
	user := session.GetLoginUser(c)
	a.broadcastInboundsUpdate(user.Id)
	notifyClientsChanged()
}

// updateInbound updates an existing inbound configuration.
func (a *InboundController) updateInbound(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.inboundUpdateSuccess"), err)
		return
	}
	inbound := &model.Inbound{
		Id: id,
	}
	if !middleware.BindAndValidateInto(c, inbound) {
		return
	}
	// Same NodeID=0 → nil normalisation as addInbound. UpdateInbound
	// loads the existing row's NodeID from DB anyway (Phase 1 doesn't
	// support migrating an inbound between nodes), but normalising here
	// keeps the wire shape consistent.
	if inbound.NodeID != nil && *inbound.NodeID == 0 {
		inbound.NodeID = nil
	}
	// Editing a remotely deployed inbound would drift the DB row away
	// from the config actually running on the target server. Cancel the
	// remote deploy in XRPanel first, then edit.
	if deployed, derr := xrpanel.NewService(database.GetDB()).RemoteInboundDeployed(id); derr != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), derr)
		return
	} else if deployed {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), errXRRemoteInboundDeployed)
		return
	}
	// Item 1: if the edit moves a local inbound to a new port, reserve
	// the new port on every deployed binding's relay first, so the
	// whole-server DNAT does not forward the node's own traffic away.
	// Remote-targeted inbounds skip this: their traffic must DNAT
	// through the relay to the target, and DeployRemoteInbound
	// reserves the port on the target instead.
	if inbound.XRTargetServerID <= 0 {
		if err := xrpanel.NewService(database.GetDB()).ReserveInboundPortOnDeployedRelays(inbound.Port); err != nil {
			jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
			return
		}
	}
	inbound, needRestart, err := a.inboundServiceFor(c).UpdateInbound(inbound)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.inbounds.toasts.inboundUpdateSuccess"), inbound, nil)
	if needRestart {
		a.xrayService.SetToNeedRestart()
	}
	user := session.GetLoginUser(c)
	a.broadcastInboundsUpdate(user.Id)
	notifyClientsChanged()
}

// setInboundSubSortIndex changes only subscription ordering without sending
// the inbound's settings/client payload.
func (a *InboundController) setInboundSubSortIndex(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.inboundUpdateSuccess"), err)
		return
	}
	type form struct {
		SubSortIndex int `json:"subSortIndex" form:"subSortIndex" binding:"required"`
	}
	var f form
	if err := c.ShouldBind(&f); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if err := a.inboundService.SetInboundSubSortIndex(id, f.SubSortIndex); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.inboundUpdateSuccess"), nil)
	websocket.BroadcastInvalidate(websocket.MessageTypeInbounds)
}

func (a *InboundController) setInboundEnable(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.inboundUpdateSuccess"), err)
		return
	}
	type form struct {
		Enable bool `json:"enable" form:"enable"`
	}
	var f form
	if err := c.ShouldBind(&f); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	needRestart, err := a.inboundService.SetInboundEnable(id, f.Enable)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.inboundUpdateSuccess"), nil)
	if needRestart {
		a.xrayService.SetToNeedRestart()
	}
	// Cross-admin sync: lightweight invalidate signal (a few hundred bytes)
	// instead of fetching + serialising the whole inbound list. Other open
	// sessions re-fetch via REST. The toggling admin's own UI already
	// updated optimistically.
	websocket.BroadcastInvalidate(websocket.MessageTypeInbounds)
}

// resetInboundTraffic resets traffic counters for a specific inbound.
func (a *InboundController) resetInboundTraffic(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.inboundUpdateSuccess"), err)
		return
	}

	needRestart, err := a.inboundService.ResetInboundTraffic(id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if needRestart {
		a.xrayService.SetToNeedRestart()
	}
	jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.resetInboundTrafficSuccess"), nil)
}

// delAllInboundClients removes every client attached to a specific inbound
// while keeping the inbound itself. Internally collects the current email
// list from settings.clients[] and feeds it into ClientService.BulkDelete,
// which handles per-inbound JSON rewriting, runtime user removal, traffic
// row cleanup, and the SyncInbound mapping pass in one optimized cycle.
func (a *InboundController) delAllInboundClients(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	emails, err := a.inboundService.EmailsByInbound(id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if len(emails) == 0 {
		jsonObj(c, service.BulkDeleteResult{}, nil)
		return
	}
	result, needRestart, err := a.clientService.BulkDelete(&a.inboundService, emails, false)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, result, nil)
	if needRestart {
		a.xrayService.SetToNeedRestart()
	}
	user := session.GetLoginUser(c)
	a.broadcastInboundsUpdate(user.Id)
	notifyClientsChanged()
}

// resetAllTraffics resets all traffic counters across all inbounds.
func (a *InboundController) resetAllTraffics(c *gin.Context) {
	needRestart, err := a.inboundService.ResetAllTraffics()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if needRestart {
		a.xrayService.SetToNeedRestart()
	}
	jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.resetAllTrafficSuccess"), nil)
}

// maxPushedClientTraffics bounds one push: each entry decodes into a whole traffic row.
const maxPushedClientTraffics = 1 << 18

// pushClientTraffics receives a master panel's aggregated per-client usage
// (see InboundService.AcceptGlobalTraffic for the storage semantics).
func (a *InboundController) pushClientTraffics(c *gin.Context) {
	var req struct {
		MasterGuid string          `json:"masterGuid"`
		Traffics   json.RawMessage `json:"traffics"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	traffics, err := json_util.DecodeCappedList[*xray.ClientTraffic](req.Traffics, maxPushedClientTraffics)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if err := a.inboundService.AcceptGlobalTraffic(req.MasterGuid, traffics); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsg(c, "success", nil)
}

// importInbound imports an inbound configuration from provided data.
func (a *InboundController) importInbound(c *gin.Context) {
	inbound := &model.Inbound{}
	err := json.Unmarshal([]byte(c.PostForm("data")), inbound)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	user := session.GetLoginUser(c)
	inbound.Id = 0
	inbound.UserId = user.Id
	// Node IDs are panel-local and not portable across panels. Drop a node
	// reference that is zero or that points to a node which doesn't exist on
	// this panel, so a cross-panel export imports as a local inbound instead of
	// failing with "record not found" when nodePushPlan looks the node up.
	if inbound.NodeID != nil {
		if *inbound.NodeID == 0 {
			inbound.NodeID = nil
		} else if exists, err := (&service.NodeService{}).NodeExists(*inbound.NodeID); err == nil && !exists {
			inbound.NodeID = nil
		}
	}

	for index := range inbound.ClientStats {
		inbound.ClientStats[index].Id = 0
		inbound.ClientStats[index].Enable = true
	}

	inbound, needRestart, err := a.inboundService.AddInbound(inbound)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.inbounds.toasts.inboundCreateSuccess"), inbound, nil)
	if needRestart {
		a.xrayService.SetToNeedRestart()
	}
	a.broadcastInboundsUpdate(user.Id)
	notifyClientsChanged()
}

// resolveHost mirrors SubService.ResolveRequest's host: trusted X-Forwarded-Host,
// else the dialed request Host. X-Real-IP names the visitor, not the panel (#6589).
func resolveHost(c *gin.Context) string {
	if isTrustedForwardedRequest(c) {
		if h := strings.TrimSpace(c.GetHeader("X-Forwarded-Host")); h != "" {
			if i := strings.Index(h, ","); i >= 0 {
				h = strings.TrimSpace(h[:i])
			}
			if hp, _, err := net.SplitHostPort(h); err == nil {
				return hp
			}
			return h
		}
	}
	if h, _, err := net.SplitHostPort(c.Request.Host); err == nil {
		return h
	}
	return c.Request.Host
}

// getFallbacks returns the fallback rules attached to the master inbound.
func (a *InboundController) getFallbacks(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "get"), err)
		return
	}
	rows, err := a.fallbackService.GetByMaster(id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "get"), err)
		return
	}
	jsonObj(c, rows, nil)
}

// setFallbacks atomically replaces the master inbound's fallback list
// and triggers an Xray restart so the new settings.fallbacks take effect.
func (a *InboundController) setFallbacks(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	type body struct {
		Fallbacks []service.FallbackInput `json:"fallbacks"`
	}
	var b body
	if err := c.ShouldBindJSON(&b); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	if err := a.fallbackService.SetByMaster(id, b.Fallbacks); err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	a.xrayService.SetToNeedRestart()
	jsonMsg(c, I18nWeb(c, "pages.inbounds.toasts.inboundUpdateSuccess"), nil)
}
