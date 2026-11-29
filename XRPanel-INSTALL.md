# XRPanel 安装 / 升级手册

XRPanel 是 3x-ui 的 fork（上游：`https://github.com/MHSanaei/3x-ui`），保留 3x-ui
全部原有功能，另加服务器/中转管理（整机 WireGuard 中转、单端口 gost/realm/socat
中转、SOCKS5 落地、Nginx 443 反代）、7 种协议组合（含 Hysteria2，经 sing-box）、
订阅地址自动替换。**每客户功能（流量/到期/分组/反向标签等）与共享域名证书这两项
是 3x-ui 本身已有的逻辑，不再重新实现，只核对保留**——见 `XRPanel-CHANGELOG.md`
开头的范围说明。

> 适用版本：本 fork 当前 HEAD（`git log --oneline -1` 为准，见 CHANGELOG）。
> 构建要求：Go 1.27.4（`go.mod` 钉死 `go 1.27.4`，CGO 必须开启，SQLite 驱动
> `mattn/go-sqlite3` 需要 C 编译器 gcc）、Node >= 26（`frontend/package.json`
> 的 `engines` 字段；本地 Node 24 会报 `EBADENGINE`，`make gen` 还需要 Node 26
> 的类型剥离）。本机开发工具链见 `tools/xrpanel-go-install.sh`。

---

## 0. 关键路径（先记住，出问题先查这里）

| 内容 | 路径 |
|---|---|
| 面板二进制（install.sh 方式） | `/usr/local/x-ui/x-ui` |
| systemd 服务 | `/etc/systemd/system/x-ui.service`，`systemctl status x-ui` |
| 数据库（默认 SQLite） | `/etc/x-ui/x-ui.db` |
| 安装结果（账号/端口/URL，600 权限） | `/etc/x-ui/install-result.env` |
| 面板证书 | `/root/cert/<域名>/fullchain.pem` 与 `privkey.pem` |
| acme.sh 状态（续期靠它） | `/root/.acme.sh/` |
| 前端构建产物（gitignored，嵌入二进制） | 仓库内 `internal/web/dist/` |
| Docker 方式数据卷 | `./db/` → `/etc/x-ui/`，`./cert/` → `/root/cert/`，`./acme/` → `/root/.acme.sh/` |

面板默认端口：install.sh 安装时随机生成（或 `XUI_PANEL_PORT` 指定）；
Docker 方式默认映射 `2053:2053`（`docker-compose.yml`），可用 `XUI_PORT` 改容器内端口。

---

## 方式 A — 一键安装（推荐，新服务器直接装本 fork）

```bash
bash <(curl -Ls https://raw.githubusercontent.com/<用户名>/CX-3XUI/main/install.sh)
```

> 把 `<用户名>` 换成仓库所有者的 GitHub 用户名。仓库名固定是 `CX-3XUI`
>（GitHub 仓库名不支持中文，中文名 `CX-3XUI魔改中转版` 只放仓库简介）。
> 前置条件：仓库里必须已发布一个 Release，附件含 `x-ui-linux-<arch>.tar.gz`
> 及同名 `.sha256`（`install.sh` 会校验，校验不匹配即中止）；脚本再从同一
> 仓库同一 tag 取 `x-ui.sh`、`x-ui.rc` 与 service 文件。Release 没发之前，
> 这条命令会 404，先按下面 A2–A3 从源码编译替换。
> 已装上游 3x-ui 的服务器也可以直接跑这条命令升级/替换为本 fork，数据库
> 与证书保留（先按 A1 备份）。

### A1. 备份（升级前必做）

```bash
systemctl stop x-ui
mkdir -p /root/xrpanel-backup/$(date +%F)
cp -a /etc/x-ui/x-ui.db /root/xrpanel-backup/$(date +%F)/x-ui.db
cp -a /usr/local/x-ui/x-ui /root/xrpanel-backup/$(date +%F)/x-ui.orig
cp -a /root/cert /root/xrpanel-backup/$(date +%F)/cert        # 面板证书
cp -a /root/.acme.sh /root/xrpanel-backup/$(date +%F)/acme.sh # 续期状态
cp -a /etc/x-ui/install-result.env /root/xrpanel-backup/$(date +%F)/ 2>/dev/null || true
```

只备份数据库不够：证书目录和 acme.sh 状态丢了就要重新申请证书；旧二进制留着是
回滚用的。

### A2. 在构建机上编译（推荐：别在 1 核小内存服务器上编译）

构建机需要 Go 1.27.4、gcc、Node >= 26。本机开发环境可用仓库自带脚本装本地 Go：

```bash
bash tools/xrpanel-go-install.sh
export PATH="$HOME/workspace/.go/go/bin:$PATH"
go version   # 应为 go version go1.27.4 linux/amd64
```

编译（前端 + 后端，产物在 `internal/web/dist/` 与 `build/x-ui` 附近，见 Makefile）：

```bash
git clone <本 fork 地址> xrpanel-3x-ui && cd xrpanel-3x-ui
make dist-stub        # 新 clone 没有 internal/web/dist/，先占位，否则 go build 报错
make build-fe         # cd frontend && npm run build，产物写入 internal/web/dist/
go build -ldflags "-w -s" -o build/x-ui main.go
```

> `make build` = `build-fe` + `go build ./...`。`npm ci` 若报
> `package.json` 与 `package-lock.json` 不同步（本仓库曾出现
> `Missing: minimatch@10.2.6 from lock file`），先用 `npm install` 同步 lock
> 再构建，构建完用 `git checkout -- frontend/package-lock.json` 恢复（不要把
> 同步 lock 的改动混进提交，除非有意升级依赖）。Node 24 本机需先装 Node 26，
> 见 `tools/xrpanel-go-install.sh` 同目录说明与 CHANGELOG 验证记录。

### A3. 替换二进制，保留配置和证书

```bash
# 在服务器上：
systemctl stop x-ui
cp /usr/local/x-ui/x-ui /usr/local/x-ui/x-ui.bak.$(date +%F)
scp 构建机:xrpanel-3x-ui/build/x-ui /usr/local/x-ui/x-ui
chmod +x /usr/local/x-ui/x-ui
# 数据库 /etc/x-ui/x-ui.db、证书 /root/cert/、acme.sh 状态一律不动
systemctl start x-ui
systemctl status x-ui --no-pager
curl -sk https://127.0.0.1:<面板端口>/<webBasePath> | head -c 200
```

- 配置（端口、账号、webBasePath、证书路径）都存在数据库里，换二进制即保留。
- 面板启动时会自动跑数据库迁移（`internal/database/db.go` 的 AutoMigrate +
  手写迁移，含 XRPanel 的 `xr_servers` / `xr_relay_bindings` /
  `xr_relay_rules` / `xr_socks5_relays` / `xr_nginx_proxies` 表）。
- 若面板打不开：先看 `journalctl -u x-ui -n 100`，再看 `/var/log/x-ui/`。

### A4. 回滚

```bash
systemctl stop x-ui
cp /root/xrpanel-backup/<日期>/x-ui.orig /usr/local/x-ui/x-ui
cp /root/xrpanel-backup/<日期>/x-ui.db /etc/x-ui/x-ui.db   # 只有数据库也被改坏时才恢复
systemctl start x-ui
```

只换回二进制通常就够；数据库只有在新版本迁移后出问题时才需要恢复（恢复会丢
迁移后产生的新数据，谨慎）。

---

## 方式 B — Docker 方式

```bash
git clone <本 fork 地址> xrpanel-3x-ui && cd xrpanel-3x-ui
docker compose up -d --build
docker compose logs -f 3xui
```

`docker-compose.yml` 要点（与上游一致，XRPanel 未改）：

- 镜像分三阶段构建：`node:26-alpine` 构建前端 → `golang:1.27-alpine` 编译
  （`CGO_ENABLED=1`，需要 gcc）→ `alpine` 运行。
- 端口：默认 `"2053:2053"`；若设 `XUI_PORT`，宿主机映射要改成同一端口。
- 卷挂载（数据持久化就靠这三行，删容器也不丢）：
  - `$PWD/db/` → `/etc/x-ui/`（数据库 `x-ui.db`）
  - `$PWD/cert/` → `/root/cert/`（面板证书）
  - `$PWD/acme/` → `/root/.acme.sh/`（acme.sh 续期状态，容器重建后自动续期仍有效）
- fail2ban 需要 `cap_add: NET_ADMIN, NET_RAW`；不用 fail2ban 可去掉
  （`XUI_ENABLE_FAIL2BAN=false`）。
- PostgreSQL 可选：`docker compose --profile postgres up -d`，并取消
  `XUI_DB_TYPE` / `XUI_DB_DSN` 的注释。

升级：

```bash
git pull
docker compose up -d --build   # 卷不动，数据库/证书/续期状态全部保留
```

回滚：`git checkout <旧提交>` 后重新 `docker compose up -d --build`；
数据库若已被新版迁移，必要时从 `./db/` 的备份恢复。

---

## 域名绑定与证书（一次申请，全节点共用）

**共享域名证书是 3x-ui 原有逻辑，XRPanel 只核对保留，不重新实现。**
面板只有一个域名，证书只申请一次，所有节点共用这一张，不给每个节点单独配
域名/证书。

1. 域名 A 记录指向面板服务器公网 IP，80 端口放行（HTTP-01 验证用）。
2. 安装时 `install.sh` 会询问 SSL 方式（域名 / IP 证书 / 自定义 / 跳过），
   域名方式走 `setup_ssl_certificate` / `ssl_cert_issue`：装 acme.sh →
   `--issue -d <域名> --standalone` → `--installcert` 到
   `/root/cert/<域名>/` → `x-ui cert -webCert <fullchain> -webCertKey <privkey>`
   写入面板配置。
3. 续期：acme.sh 自带 cron，`--reloadcmd "systemctl restart x-ui"`（Docker
   方式下 entrypoint 从 `/root/.acme.sh/` 恢复续期任务）。
4. 已有证书想换域名：重新跑一次证书申请流程，或手动把新证书放到
   `/root/cert/<新域名>/` 再执行
   `x-ui cert -webCert /root/cert/<新域名>/fullchain.pem -webCertKey /root/cert/<新域名>/privkey.pem`
   并重启面板。
5. 节点侧：建节点（VLESS-WS-TLS、VMess-WS-TLS、Trojan-TLS、Hysteria2 等需 TLS
   的预置）时直接取面板证书路径；证书未就绪时创建会被拦截并报错，不会生成
   看似可用的链接。

> ⚠️ 未在真机验证：acme.sh 真机证书申请与续期尚未在真机上验证通过
> （见 CHANGELOG“未验证项”）。首次部署请在面板上实际走一次申请流程并确认
> 浏览器能正常打开 `https://<域名>:<端口>/<webBasePath>`。

## Nginx 443 反代

两种做法，二选一：

**做法 1 — 面板自己挂证书（默认）**：面板直接监听 443 或自定义端口并挂
`/root/cert/<域名>/` 的证书，Nginx 只做 443 → 面板端口的反代：

```nginx
server {
    listen 443 ssl;
    server_name <面板域名>;
    ssl_certificate     /root/cert/<面板域名>/fullchain.pem;
    ssl_certificate_key /root/cert/<面板域名>/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:<面板端口>;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

证书续期后要 `systemctl reload nginx`；若用 install.sh 的域名证书流程，
可把 `--reloadcmd` 改成 `systemctl reload nginx ; systemctl restart x-ui`。

**做法 2 — Nginx 终结 TLS**：面板选“跳过 SSL”（HTTP），只监听
`127.0.0.1:<面板端口>`，TLS 全由 Nginx 终结。面板不对公网暴露，相对更安全；
订阅/节点地址仍用面板域名。

面板内也有“XRPanel Nginx”页面，可为一台服务器生成并一键部署反代站点的
Nginx 配置（`internal/xrpanel/deploy.go` 的 `DeployNginxProxy`）。同样：
**真机 Nginx 一键部署尚未在真机验证**，首次使用请先在服务器上检查生成的
配置文件再 `nginx -t`。

## 首次添加服务器（示例，不自动添加）

面板不会预置任何服务器。下面地址**只是示例**，按自己真实的服务器填写，
不要照抄：

| 角色 | 示例地址 | 说明 |
|---|---|---|
| 中转（relay） | `zoro`，`72.249.207.160`，SSH 端口 `11809` | CN2 GIA，美国洛杉矶；用户先连它，再由它中转到落地 |
| 落地（landing） | `greencloud`，`96.9.228.8`，SSH 端口 `22`（默认） | 香港；最终出口 IP 是它的 |

在面板“XRPanel → 服务器”页添加：

1. 填名称、IP/域名、SSH 端口、用户名（一般 `root`）、密码或私钥。
   密码/私钥只存服务端，列表页只显示“已配置/未配置”，不会回显。
2. 点“测试连接”确认 SSH 通，再保存。
3. 再去“XRPanel → 中转”建绑定（整机 WireGuard）或单端口规则
   （如 `32865 → 59596` 这种中转监听端口 → 落地服务端口），点“一键部署”。
   部署失败时面板会保存完整日志，先看日志再重试，不要反复点。

> ⚠️ 未在真机验证：真机 SSH 一键部署**未在真机验证通过**。请在新面板补全
> SSH 信息后亲自点一次“一键部署”确认；若失败，把面板保存的部署日志发给
> Muse 分析修复（2026-11-27 的旧面板上同类部署曾验证成功，但新面板代码是
> 重写的，不能直接沿用旧结论）。

## 部署后检查清单

- [ ] 面板 `https://<域名>:<端口>/<webBasePath>` 能打开并登录
- [ ] `systemctl status x-ui` 为 active；`journalctl -u x-ui -n 50` 无报错
- [ ] 数据库文件存在：`ls -l /etc/x-ui/x-ui.db`（Docker：`./db/x-ui.db`）
- [ ] 证书文件存在且未过期：`openssl x509 -in /root/cert/<域名>/fullchain.pem -noout -dates`
- [ ] 面板“XRPanel → 服务器”能加服务器并测试 SSH 连通
- [ ] 建一个测试 inbound，订阅链接能正常拉取；开了订阅自动替换后，链接里的
      地址应变成中转入口地址、端口默认不变
- [ ] Hysteria2 节点（sing-box 核心）客户端能连通（⚠️ 真机连通性尚未验证）

## 常见问题

- **面板升级后打不开 / 空白页**：前端构建产物 `internal/web/dist/` 是
  编译时嵌入的；只换了 Go 二进制没重新构建前端就会出现。重新 `make build-fe`
  再编译 Go 二进制。调试模式（`XUI_DEBUG=true`）下 JS/CSS 走磁盘，也要重启
  `go run .` 才生效。
- **go build 报错 `pattern all:dist: no matching files found`**：新 clone
  缺 `internal/web/dist/`，先跑 `make dist-stub`。
- **`CGO_ENABLED=0` 构建失败**：SQLite 驱动需要 CGO，不要关；装 gcc。
- **Node 版本报错**：前端要求 Node >= 26；`npm ci` 报 lock 不同步时用
  `npm install` 同步后构建，构建完恢复 lock 文件。
- **证书申请失败**：先确认域名 A 记录已指向本机、80 端口对外可达、没有
  别的程序占 80；看 `~/.acme.sh/` 下的日志。
