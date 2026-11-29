# XRPanel 改动说明（vs 上游 3x-ui v3.11.0）

> 本文档讲清楚 XRPanel 相对上游 3x-ui 改了哪里。逐项开发记录见
> [XRPanel-CHANGELOG.md](XRPanel-CHANGELOG.md)（900+ 行，按时间倒序），
> 安装/升级见 [XRPanel-INSTALL.md](XRPanel-INSTALL.md)。
> 基线：上游 3x-ui v3.11.0，HEAD `22ffae3`；构建要求 Go 1.27.4（CGO 必须开，
> SQLite 驱动需要 gcc）+ Node ≥ 26。

## 0. 总览

XRPanel 是 3x-ui v3.11.0 的 fork，保留上游全部原有功能，另加一整套
“多服务器中转管理”，一句话概括每项：

- **服务器集中管理**：面板里加多台服务器（SSH 凭据加密存），一键测连通、一键开 BBR、一键装 Xray+sing-box。
- **隧道一键中转**：整机 WireGuard 中转（整台服务器的流量经落地机出网）+ 单端口规则（一个端口转发到落地机的一个服务端口）。
- **SOCKS 一键中转**：按“客户端 + 入站”把流量经 SOCKS5 落地机出网，手机继续导原来的 VMess/VLESS 节点，不用换链接。
- **Nginx 反代**：给一台服务器一键部署 Nginx 反代站点。
- **集中式 Xray + 出口**：所有入站跑在面板本机 Xray 上，每台别的服务器只当“出口”（gost SOCKS5），入站按个选出口；流量统计、在线状态、IP 限制、月限全部恢复可见。
- **协议组合**：7 个一键预置（含 Hysteria2，走 sing-box），端口随机生成不再全是 443。
- **订阅自动替换**：订阅下发时按已部署的中转自动改写节点地址，订阅者只更新订阅就能用。
- **远程入站 SSH 下发**：入站可以直接部署到别的服务器上跑独立核心（Xray/sing-box）。
- **客户端关联入站**：补了上游缺的唯一一个客户端字段（见 §5）。

新表（表名前缀 `xr_`，与上游表分离，随面板启动 AutoMigrate 自动建表）：
`xr_servers`、`xr_relay_bindings`、`xr_relay_rules`、`xr_socks5_relays`、
`xr_nginx_proxies`、`xr_egresses`、`xr_relay_config`、`xr_remote_inbounds`。

## 1. 新增功能

### 1.1 服务器集中管理（`frontend/src/pages/xrpanel/ServersPage.tsx`）

- 服务器增删改查：名称、IP/域名、SSH 端口、用户名、密码或私钥；密码/私钥
  AES-256-GCM 加密存库（`internal/xrpanel/crypto.go`），API 只返回“已配置/未配置”，永不回显。
- 每台服务器可配保留端口（面板 3500、订阅 2096、SSH、WireGuard 等系统端口默认已含），整机中转的 DNAT 会跳过这些端口。
- “测试连接”走面板自管 known_hosts（`/etc/x-ui/xrpanel_known_hosts`）SSH 测连通，失败时报出阶段（连接/认证/执行）与修复方向。
- 一键开启 BBR+fq、一键安装 Xray+sing-box（见 §1.9）。
- 后端：`internal/xrpanel/{models,service,routes,ssh,crypto,ports,server_setup}.go`，
  路由挂在 `/panel/api/xrpanel/servers` 下。

### 1.2 隧道一键中转（`frontend/src/pages/xrpanel/RelayPage.tsx`）

- **整机绑定**：中转机 ↔ 落地机建立 WireGuard 隧道（默认端口 51820+索引），
  中转机用专用 nat 链 `XR-RELAY` 把非保留端口流量 DNAT 到落地机，落地机用
  table 200 策略路由回程；部署/取消部署/更新绑定（不用先取消）/部署日志。
  部署脚本幂等，两步 SSH（避开 30 秒请求超时），部署后等握手再报成功。
- **单端口规则**：中转监听端口 → 落地服务端口，TCP/UDP，工具四选一
  （gost / realm / socat / iptables），监听端口支持服务端随机（20000–39999，
  避开已用端口）；TCP 走 iptables DNAT 快路径，UDP 走转发进程（iptables 工具除外）。
- 每个绑定独占隧道身份：索引 i → 网段 `10.99.0.(4i)/30`、接口 `xrpanel<i>`、
  中转 `10.99.0.(4i+1)`、落地 `10.99.0.(4i+2)`、WG 端口默认 51820+i
  （10.99.0.0/24 共 64 个槽位）；整机模式同时只能部署一个，纯隧道模式可多个。
- 后端：`internal/xrpanel/{deploy,tunnel,binding_refresh,models,service,routes}.go`。

### 1.3 SOCKS 一键中转（`frontend/src/pages/xrpanel/Socks5Page.tsx`，A 方案）

- 部署时在面板本机 Xray 配置里写一条 socks 出站（tag `xr-socks5-<id>`，
  指向手动填写的落地 SOCKS5 IP:端口，带账号密码）+ 一条路由规则
  （该客户端邮箱 + 该入站 tag → 该出站），插在模板规则之前；取消部署即删掉。
- 手机继续导原来的 VMess/VLESS 节点，不用改连 SOCKS5 节点；中转机必须是面板本机
  （不是本机就明确报错、不部署）；部署前先从中转机探测落地 SOCKS5 是否通、握手是否过。
- “测试连接”按钮：从中转机实测，返回延迟毫秒数与握手是否验证过。
- 后端：`internal/xrpanel/{socks5_egress,service,routes,deploy}.go`，
  注入在 `internal/web/service/xray.go` 的 `GetXrayConfig` 里。

### 1.4 Nginx 反向代理（`frontend/src/pages/xrpanel/NginxPage.tsx`）

- 反代条目管理：域名、部署到面板本机或某服务器、监听端口、上游地址:端口、
  TLS 与证书状态；一键部署生成站点配置并 `nginx -t` 后 reload。
- 启用 TLS 但未填证书/密钥路径时红色提示“证书未就绪”，该条目部署禁用。
- 后端：`internal/xrpanel/{models,service,routes,deploy}.go`（`DeployNginxProxy`）。

### 1.5 集中式 Xray 与出口（egress）

- **模型**：所有入站跑在面板本机（zoro）的 Xray 上；别的服务器不再跑 Xray，
  只当出口——面板经 SSH 在上面部署 gost SOCKS5 转发，监听在隧道地址
  （如 `10.99.0.2:1080`，不绑 0.0.0.0），账号默认 `egress`、密码随机 20 位、
  AES 加密存，systemd 单元 `xrpanel-egress-<id>`、开机自启；部署完从面板本机
  经隧道探活，探活失败不标记已部署。
- **入站“出口”选择**：入站行新增 `xr_egress_server_id`（0=直出，>0=出口服务器 id，
  落库）；面板本机 Xray 配置里按入站 tag 加 socks 出站（tag `xr-egress-<serverId>`，
  一出口服务器一个出站，多入站共用）+ 路由规则，插在每客户端 SOCKS5 规则之后、
  模板规则之前；改出口会强制 Xray 重启（见 §4 第一项），否则规则进不了配置。
- **迁移**：远程入站可原地迁回本机（ID、端口、协议、UUID、客户端、流量记录全保留），
  旧远程单元先留着当回滚，验证通过后再清理；回滚、清理旧单元、切换守卫齐全。
- **纯隧道模式**：绑定新增 `Mode`（`whole`=整机默认，`tunnel`=纯隧道）；
  纯隧道只留 WireGuard 隧道，DNAT + MASQUERADE 去掉，落地机默认路由恢复走自己的
  公网网口；切换时若落地机上还剩已部署远程入站则拒绝。
- 后端：`internal/xrpanel/{egress,migration}.go` + `internal/web/service/{inbound,xray}.go`；
  前端：入站表单“出口”下拉框、中转页模式切换、入站行“迁移到本地”。

### 1.6 协议组合与随机端口

- 7 个预置（`internal/xrpanel/presets.go`，前端 `frontend/src/lib/xray/protocol-presets.ts`）：
  VLESS+Reality+Vision、VLESS+WS+TLS、VLESS+XHTTP+Reality、VMess+WS+TLS、
  Trojan+TLS、Shadowsocks 2022、Hysteria2（走 sing-box，Xray 不支持 Hysteria2 服务端）。
  选一个自动填协议/传输/安全/端口，并生成 UUID/密码/Reality 密钥对。
- 端口全部随机：从 20000–39999 抽，避开已有入站端口、目标机保留端口、
  单端口规则端口、SOCKS5 端口；显式填的端口仍优先。TLS/Hysteria2 组合需面板
  共享证书，未就绪时明确拦截，不生成看似可用的链接。

### 1.7 订阅自动替换

- 策略表 `xr_relay_config`（id 恒为 1）：`AutoReplace` 总开关（默认开）、
  `DisplayAddressOverride` 手动展示地址、`panelDomain` 统一展示域名。
- 下发订阅时（Base64 / Clash / sing-box 三种体 + 链接 Tab）按已部署的中转改写：
  整机绑定换地址、端口不变；单端口规则换地址、端口换成监听端口；
  只匹配服务端口等于映射目标端口的链接；`AutoReplace=false` 关掉；
  手动展示地址非空时优先。
- 后端：`internal/xrpanel/{relay_config,subreplace}.go`、
  `internal/sub/xrpanel_relay.go`，接线在 `internal/sub/{controller,links}.go`。

### 1.8 远程入站 SSH 下发

- 入站表单可选“部署到的服务器”，面板经 SSH 把入站下发到目标机跑独立核心：
  Xray 协议生成 Xray 配置（`listen` 强制 `0.0.0.0`），Hysteria2 生成 sing-box 配置；
  TLS 证书从面板本机读出、base64 嵌进脚本、写到目标机 `/etc/xrpanel/certs/`；
  systemd 单元 `xrpanel-inbound-<id>.service`，开机自启。
- 下发前预检：目标机自动加保留端口 → 端口检查 → ProbeTarget（核心二进制路径、
  未跟踪残留单元）→ 从面板库注入 clients（空 clients 直接报错，不再下发
  “有握手无数据”的空配置；同一邮箱两个 UUID 直接报错，Xray 会因此反复重启）。
- 删入站先取消远程部署（失败则面板行保留、可重试）；`CleanupStaleRemoteUnits`
  只清未跟踪的残留单元。
- 后端：`internal/xrpanel/remote_inbound.go`，表 `xr_remote_inbounds`
  （pending/deployed/failed/migrated）。

### 1.9 一键装机：BBR 与 Xray+sing-box（`internal/xrpanel/server_setup.go`）

- “一键开启 BBR+fq”：查内核是否支持 BBR（不支持先 `modprobe tcp_bbr`），
  幂等写 `/etc/sysctl.conf` 并立即生效、再读校验；已是 bbr 时什么都不改、返回
  `alreadyEnabled`；永不重启服务器。
- “一键安装 Xray+sing-box”：SSH 过去只装两个核心二进制，不装 3x-ui、不建面板、
  不建单元，放到远程入站部署器最先找的位置（`/usr/local/x-ui/bin/` + 软链）。
  Xray 固定 v26.10.31（面板本机跑的版本）；sing-box 安装时取 GitHub 最新稳定版，
  API 不通回落 v1.11.14；两个版本都校验通过才报成功，任一步失败都带步骤名与完整输出。
- 结果存服务器行 `SetupStatus` / `SetupLog`，列表“一键装机”列直接显示。

### 1.10 客户端关联入站

- 上游缺的唯一一个客户端字段：`Client.AssociatedInbounds` /
  `ClientRecord.AssociatedInbounds`（`associated_inbounds` 列，逗号分隔 ID），
  接通 `ToRecord()` / `ToClient()` / `MergeClientRecord()`，否则存取会丢字段。
  客户端编辑弹窗里多选关联入站（全选/全部清除）。

## 2. 改动的上游文件（为什么改）

只改接线点与确实要改的行为，上游业务逻辑未重写：

| 文件 | 改动原因 |
|---|---|
| `internal/database/db.go` | AutoMigrate 追加 `xrpanel.AllModels()`；删 SOCKS5 旧 `landing_id` 列的显式迁移（AutoMigrate 不删列） |
| `internal/database/model/model.go` | 只加三个字段：`Client.AssociatedInbounds`、`Inbound.XREgressServerID`（落库）、`Inbound.XRTargetServerID`（`gorm:"-"` 请求态，不落库） |
| `internal/sub/controller.go`、`internal/sub/links.go` | 三个订阅下发入口 + 链接 Tab 接入 `ApplyRelayToBody`（订阅自动替换真正生效） |
| `internal/web/controller/inbound.go` | 新建入站可选远程下发、失败回滚、删入站先取消远程部署、新建本地入站自动刷新绑定 |
| `internal/web/service/inbound.go` | 改出口强制 Xray 重启（§4）、远程部署时跳过本地 Xray 推送（`SkipLocalRuntime`）、新建入站自动加保留端口 |
| `internal/web/service/xray.go` | `GetXrayConfig` 里注入 SOCKS5 出站/路由规则与每入站出口规则 |
| `internal/web/web.go` | 挂 `xrpanel.RegisterRoutes`（session 登录 + CSRF，与面板其余接口一致） |
| `internal/web/translation/*.json`（14 个语言） | 侧边栏四个新名字、新提示文案（zh-CN 中文原文、zh-TW 繁体、其余英文兜底） |
| `frontend/src/layouts/AppSidebar.tsx` | 新增“XRPanel 中转”分组（后移到 Clients 下面）、四个页面重命名 |
| `frontend/src/routes/panelRoutes.tsx` | 注册 `/xrpanel/servers`、`/xrpanel/relay`、`/xrpanel/socks5`、`/xrpanel/nginx`；删 `/sponsors` 路由（后端与页面文件保留） |
| `frontend/src/pages/inbounds/form/InboundFormModal.tsx` | 协议组合下拉、部署到的服务器下拉、出口下拉框 |
| `frontend/src/pages/inbounds/list/*` | 序号列、行操作“部署到远程”“迁移到本地”、删除释放端口 |
| `frontend/src/pages/clients/*` | 链接 Tab 的中转替换标记、关联入站多选、IP 限制下方“已记录 IP” |
| `frontend/src/components/command-palette/CommandPalette.tsx` | 删 `/sponsors` 关键词，补 XRPanel 四条路由关键词 |
| `frontend/src/models/dbinbound.ts` | 补新字段 |
| `Makefile` | 新增 `xrpanel-vet` / `xrpanel-test` / `xrpanel-verify`（只跑 `./internal/xrpanel/...`，上游目标未动） |
| `install.sh` | 改成本 fork 的 release 地址（见下 §6），其余逻辑未动 |
| `tools/xrpanel-go-install.sh` | 新增：本地装 Go 1.27.4 的一键脚本 |
| `internal/xrpanel/*.go`、`frontend/src/pages/xrpanel/*`、`frontend/src/api/xrpanel.ts` 等 | 全新文件，见 §1 |

## 3. 与上游不同的行为

- **新建远程入站不再强制立即部署**：没有已启用客户端关联时留行、状态“未部署”，
  提示“先添加客户端再部署”，不报错、不删行；部署失败也不删行，记 failed、可重试；
  列表行操作有“部署到远程”入口。
- **入站列表显示序号而非数据库 ID**：按当前显示顺序（排序+筛选后）实时算 1..N，
  删一个后面的自动往前进，翻页接着顺延；真实 ID 一处不动（排序、编辑表单、详情里保留）。
- **删除入站释放保留端口**：删入站时把该端口从保留端口里去掉（别的入站共用、
  系统端口、单端口规则监听端口、SOCKS5 端口不释放），并触发一次绑定更新（5 秒防抖合并）。
- **改入站出口会触发 Xray 重启**：设置/更换/清掉出口时强制 `needRestart=true`，
  30 秒内的定时任务重启 Xray 重新生成配置（否则出口规则进不了配置，入站继续直出）。
- **新建本地入站自动刷新已部署整机绑定**：不用用户再点“更新绑定”（5 秒防抖合并一次）。
- **SOCKS5 是 Xray 路由方式**：不再是独立 gost 监听；老 gost 条目重装后需重新部署一次。
- **整机模式同时只能部署一个**（DNAT 链 XR-RELAY 每中继一条共用），第二个会中文报错拒绝；
  纯隧道模式可多个。
- **订阅默认开启自动替换**（`AutoReplace` 默认开），只有已部署的中转才参与改写。
- **侧边栏**：新增“XRPanel 中转”分组，四个页面重命名为服务器集中管理 / 隧道一键中转 /
  SOCKS 一键中转 / Nginx；赞助商入口从侧边栏移除（后端 `/sponsors` 接口与页面文件保留）。
- **`install.sh` 装本 fork 的 release**，不再装上游（见 §6）。

## 4. 2026-11-29 修复链（都在当前二进制里）

1. **出口切换不触发 Xray 重启**：改入站出口/新建带出口的入站后，面板只热更新入站本身，
   出口的 socks 出站 + 路由规则进不了配置，入站继续直出。修：`UpdateInbound` 在出口
   字段变化时、`addInbound` 在新建带出口入站时强制 `needRestart=true`。
2. **多出口修复 + 全面审计 A1–A8**：原来所有绑定共用接口 `xrpanel0` 与隧道地址
   `10.99.0.1/10.99.0.2`，部署第二个绑定会把第一个顶掉。修：每绑定独占隧道身份
   （§1.2）；审计另修 8 项：隧道模式部署/取消碰共用 XR-RELAY 链、落地清理共享 table 200、
   隧道验证标记全局化、整机链抢新隧道握手、远程端口检查不分模式、规则监听端口不在保留列表、
   WG 端口共用 51820。
3. **隧道开机持久化**：绑定部署只在当时生效，重启后隧道就没了。修：部署时两端启用
   `wg-quick@xrpanel<N>`，中转端 sysctl 写进 `/etc/sysctl.d/99-xrpanel.conf`，
   出口 gost 单元声明 `After/Wants= wg-quick@xrpanel<N>`；取消时两端 disable 并删配置。
4. **单端口 DNAT 持久化**：gost/realm/socat 规则重启后只丢 TCP 快路径 DNAT，
   iptables 工具的规则重启后彻底失效。修：每规则部署写独立脚本
   `/usr/local/bin/xrpanel-dnat-<id>.sh`（幂等 `-C/-A`）+ oneshot 单元
   `portfwd-<id>-dnat.service` 并 enable，部署时立即执行一次；取消时 disable 并删除。
5. **单端口 SNAT 修复**：纯隧道模式下单端口 TCP 从外网根本不通——DNAT 只改目的地址、
   落地机默认路由是自己的公网网关，回包直接回客户端被丢弃。修：每规则在 POSTROUTING
   加一条 MASQUERADE（只匹配该规则被 DNAT 后的流量，`-p <proto> -d <landingIP>
   --dport <targetPort>`），与 DNAT 行放进同一个脚本/单元；取消时只有当没有其他
   已部署规则共享同一个（landing，目标端口，协议）时才删 SNAT 行（查库失败宁可保留）。
   取舍：落地机看到的源地址变成中转机 IP（与原来整机模式的 MASQUERADE 一样）。

当前二进制：82,115,512 字节，md5 `4fcb947e1572e4677c529586f3730922`，v3.11.0。
上面五项全部包含在内，装一次新的即可，不回退。

## 5. 刻意没动的东西

- **每客户端功能全部是上游原有功能**：邮箱、流量上限、IP 限制、过期时间、
  首次使用后开始（延迟启动）、自动续期、备注、分组、反向标签、启用、重置流量、
  关联入站多选——逐项核对过，只补了 `AssociatedInbounds` 一个确实缺失的字段
  （一度误加的 `ReverseTag` 是重复实现，已删除）。
- **共享面板域名证书**：一个面板域名证书全节点共用，是上游原有逻辑；本 fork
  最初写的证书管理模块已删除，只保留最小拦截（`cert_guard.go`）：TLS/Hysteria2
  节点在证书未就绪时明确拦截，不生成看似可用的链接。证书申请与续期仍走 acme.sh。
- **上游入站/订阅/机器人/API 业务逻辑**除 §2 接线点外未动；远程入站 SSH 部署代码
  在集中式之后仍保留可用。
- **赞助商后端与页面文件保留**，只去掉了侧边栏入口。
- **示例服务器不硬编码**：zoro/greencloud 只写在文档里当例子，不会预置进数据库。

## 6. 安装方式（本 fork）

- **一键安装**：`install.sh` 已改成本 fork 的 release 地址，变量在脚本顶部，
  可用环境变量覆盖（见 `install.sh` 顶部注释）：
  `XUI_REPO_OWNER`（默认占位 `YOUR_GITHUB_USERNAME`，发布前必须换成真实用户名）、
  `XUI_REPO_NAME`（默认 `CX-3XUI`；GitHub 仓库名只允许英文、数字与 `- _ .`，
  中文名 `CX-3XUI魔改中转版` 不能做仓库名，只能放仓库简介里）。
  一键命令（发布后）：`bash <(curl -Ls https://raw.githubusercontent.com/<用户名>/CX-3XUI/main/install.sh)`。
  脚本从本 fork 的 GitHub Release 拉 `x-ui-linux-<arch>.tar.gz`（附 `.sha256` 校验，
  不匹配即中止安装），再从同一仓库同一 tag 取 `x-ui.sh`、`x-ui.rc` 与 service 文件。
- **从源码编译**：Go 1.27.4 + gcc + Node ≥ 26，
  `make dist-stub && make build-fe && go build -ldflags "-w -s" -o build/x-ui main.go`，
  或 Docker：`docker compose up -d --build`（卷 `./db/`、 `./cert/`、 `./acme/` 持久化）。
  详见 [XRPanel-INSTALL.md](XRPanel-INSTALL.md)。
- **升级已装 3x-ui 的服务器**：先备份 `/etc/x-ui/x-ui.db` + `/root/cert` +
  `/root/.acme.sh` + 旧二进制，再替换 `/usr/local/x-ui/x-ui` 并重启；
  配置、证书、数据库不动，新表随面板启动 AutoMigrate 自动建表。

## 7. 已知未验证（不要谎称已验证）

- Hysteria2 真机连通、Docker 全流程、BBR/Xray+sing-box 按钮在全新服务器上的表现、
  真机证书申请（acme.sh）与续期、真机 Nginx 一键部署，均只在本地通过测试、未在真机验证；
  详见 [XRPanel-CHANGELOG.md](XRPanel-CHANGELOG.md) 各节末尾的“仍未验证”。
- 非 systemd 主机（如 Alpine/OpenRC）：`wg-quick@` 与 DNAT/SNAT 单元的 enable 只打 WARN，
  重启后隧道/规则需手动恢复。
- 隧道池 `10.99.0.0/24` 最多 64 个绑定；WG 端口默认 51820+索引，手动改成相同端口会被部署检查拒绝。
- 订阅整机映射按落地地址取第一条；不要把单端口规则和整机绑定配在同一落地、不同中转机上。
