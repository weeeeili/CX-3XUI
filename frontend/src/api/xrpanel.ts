// XRPanel 中转后端接口（对齐仓库内已实现的 Go 后端 internal/xrpanel/routes.go
// 与 models.go / service.go；不是任务初版约定的简写路径——实际路由以仓库为准）。
//
// 基础路径：/panel/api/xrpanel/
//   servers        GET list / get/:id；POST add / update/:id / del/:id / test/:id；
//                  GET randomPort/:id（服务端挑空闲监听端口）
//   relay-bindings GET list / get/:id；POST add / update/:id / del/:id / deploy/:id / cancel/:id
//   relay-rules    同上
//   socks5-relays  GET list / get/:id；POST add / update/:id / del/:id / deploy/:id / cancel/:id
//                  （deploy = 启动，cancel = 停止并清理）
//   nginx-proxies  GET list / get/:id；POST add / update/:id / del/:id / deploy/:id / cancel/:id
//                  （Nginx 站点配置由后端 deploy 时生成并下发，无独立 generate 接口）
//
// 字段名与后端 JSON 一致：服务器用 address（非 host）、reservedPorts 为逗号分隔
// 字符串；绑定/规则用 relayId / landingId；SOCKS5 只用 relayId（无落地机）；
// SOCKS5 端口字段为 socksPort；另有关联客户 clientId、入站 inboundId
//（0 = 未关联）与可选的 SOCKS5 出口 IP socksIp（空 = 用中转机地址）；
// 部署日志没有独立接口，日志存在行记录的 log 字段里，随 list / get 返回。
// 凭证（密码/私钥）后端只返回 configured 标志，永不回显。
// 响应信封为 { success, msg, obj }，与 HttpUtil 一致。
import { HttpUtil, type Msg } from '@/utils';

export const XRPANEL_API_BASE = '/panel/api/xrpanel';

export type XrDeployStatus = 'pending' | 'deployed' | 'failed' | 'disabled' | 'migrated';
export type XrSocks5Status = 'pending' | 'deployed' | 'failed' | 'disabled';
/** 绑定模式：'whole' = 整机中转（DNAT），'tunnel' = 纯隧道（只留 WireGuard）。 */
export type XrBindingMode = 'whole' | 'tunnel';

/** 部署状态的中文文案；'migrated' = 远程入站已迁回本机（回滚用旧单元还在）。 */
export function xrDeployStatusLabel(status: XrDeployStatus): string {
  switch (status) {
    case 'deployed':
      return '已部署';
    case 'failed':
      return '部署失败';
    case 'disabled':
      return '已禁用';
    case 'migrated':
      return '已迁移';
    default:
      return '待部署';
  }
}

export interface XrServer {
  id: number;
  name: string;
  /** 服务器 IP / 域名（后端字段 address） */
  address: string;
  sshPort: number;
  username: string;
  authType?: 'password' | 'key';
  /** 保留端口：后端存逗号分隔字符串，整机中转时不转发这些端口 */
  reservedPorts: string;
  remark?: string;
  passwordConfigured?: boolean;
  privateKeyConfigured?: boolean;
  /** 一键装机最近一次状态（bbr-ok / bbr-already / bbr-failed / cores-ok / cores-failed），后端存在 setupLog 时才有。 */
  setupStatus?: string;
  setupLog?: string;
  createdAt?: number;
  updatedAt?: number;
}

/** 按当前认证方式判断 SSH 是否已配置（与后端 XRServer.AuthConfigured 一致）。 */
export function serverConfigured(s: XrServer): boolean {
  return s.authType === 'key' ? !!s.privateKeyConfigured : !!s.passwordConfigured;
}

export interface XrRelayBinding {
  id: number;
  relayId: number;
  landingId: number;
  wgPort: number;
  tunnelSubnet: string;
  /** 隧道索引：每个绑定独占一个 /30（索引 0 = 10.99.0.0/30，老绑定补齐后也是 0）。 */
  tunnelIndex?: number;
  /** 隧道接口名：xrpanel<索引>，如 xrpanel0 / xrpanel1。 */
  tunnelInterface?: string;
  /** 隧道两端 IP：中继 10.99.0.(4i+1)，落地 10.99.0.(4i+2)。 */
  tunnelRelayIp?: string;
  tunnelLandingIp?: string;
  /** 绑定模式：'whole' = 整机中转，'tunnel' = 纯隧道；老行无该字段时按 whole 处理。 */
  mode?: XrBindingMode;
  status: XrDeployStatus;
  /** 毫秒时间戳，0 = 未部署过 */
  deployedAt?: number;
  log?: string;
}

/** 绑定的生效模式：老行 mode 为空时按整机中转处理。 */
export function bindingMode(b: XrRelayBinding): XrBindingMode {
  return b.mode === 'tunnel' ? 'tunnel' : 'whole';
}

export function bindingModeLabel(b: XrRelayBinding): string {
  return bindingMode(b) === 'tunnel' ? '纯隧道' : '整机中转';
}

export interface XrRelayRule {
  id: number;
  relayId: number;
  landingId: number;
  /** 中转机监听端口 */
  listenPort: number;
  /** 落地机目标端口（Xray 入站端口） */
  targetPort: number;
  protocol: 'tcp' | 'udp' | 'tcp+udp';
  tool: 'gost' | 'realm' | 'socat' | 'iptables';
  enabled: boolean;
  status: XrDeployStatus;
  deployedAt?: number;
  log?: string;
}

export interface XrSocks5Relay {
  id: number;
  relayId: number;
  /** 关联客户的记录 id，0 = 未关联（老记录可能缺失该字段） */
  clientId?: number;
  /** 关联入站的 id，0 = 未关联（老记录可能缺失该字段） */
  inboundId?: number;
  /** SOCKS5 出口 IP；空 = 连接信息用中转机地址 */
  socksIp?: string;
  socksPort: number;
  username: string;
  passwordConfigured?: boolean;
  status: XrSocks5Status;
  deployedAt?: number;
  log?: string;
}

export interface XrRelayConfig {
  id: number;
  autoReplace: boolean;
  displayAddressOverride?: string;
  /** 统一展示域名；设置后所有中转节点的订阅地址都用它，不再混用中转机 IP。 */
  panelDomain?: string;
  updatedAt?: number;
}

export interface XrRemoteInbound {
  id: number;
  inboundId: number;
  serverId: number;
  core: string;
  /** 'migrated' = 入站已迁回本机 Xray，旧远程单元还留着当回滚。 */
  status: XrDeployStatus;
  deployedAt?: number;
  log?: string;
}

/** 集中式 Xray 的出口：一台服务器上的 gost SOCKS5（监听隧道地址 10.99.0.2），
 * 面板本机 Xray 经它出站。密码后端只返回 configured 标志，永不回显。 */
export interface XrEgress {
  id: number;
  serverId: number;
  socksPort: number;
  username: string;
  passwordConfigured?: boolean;
  status: XrDeployStatus;
  deployedAt?: number;
  log?: string;
}

export interface XrEgressInput {
  serverId: number;
  /** 默认 1080 */
  socksPort?: number;
  /** 默认 egress */
  username?: string;
  /** 为空时后端随机生成 */
  password?: string;
  clearPassword?: boolean;
}

/** 一次迁移 / 回滚 / 清理的结果：步骤、检查与完整日志都展示给操作者。 */
export interface XrMigrationResult {
  inboundId: number;
  inboundRemark: string;
  egressServerId?: number;
  egressServerName?: string;
  steps: string[];
  log: string;
  checks?: string[];
}

export interface XrNginxProxy {
  id: number;
  /** 0 = 面板本机，否则为部署目标服务器 id */
  serverId: number;
  name: string;
  domain: string;
  listenPort: number;
  upstreamAddress: string;
  upstreamPort: number;
  enableTls: boolean;
  certPath?: string;
  keyPath?: string;
  status: XrDeployStatus;
  deployedAt?: number;
  log?: string;
}

export interface XrServerInput {
  name: string;
  address: string;
  sshPort: number;
  username: string;
  authType: 'password' | 'key';
  password?: string;
  privateKey?: string;
  /** 逗号分隔，后端会规范化 */
  reservedPorts: string;
  remark?: string;
}

export interface XrRelayBindingInput {
  relayId: number;
  landingId: number;
  wgPort?: number;
  tunnelSubnet?: string;
}

export interface XrRelayRuleInput {
  relayId: number;
  landingId: number;
  listenPort: number;
  targetPort: number;
  protocol: 'tcp' | 'udp' | 'tcp+udp';
  tool: 'gost' | 'realm' | 'socat' | 'iptables';
  enabled: boolean;
  /** 为 true 时后端随机挑空闲监听端口，忽略 listenPort */
  randomListenPort?: boolean;
}

export interface XrSocks5Input {
  relayId: number;
  /** 关联客户的记录 id（必填，表单保证 > 0） */
  clientId: number;
  /** 关联入站的 id（必填，表单保证 > 0） */
  inboundId: number;
  /** 落地 IP（出口 IP），必填，手动填写；面板不登落地机 */
  socksIp: string;
  socksPort: number;
  username: string;
  password: string;
}

export interface XrNginxProxyInput {
  serverId: number;
  name: string;
  domain: string;
  listenPort: number;
  upstreamAddress: string;
  upstreamPort: number;
  enableTls: boolean;
  certPath?: string;
  keyPath?: string;
}

function silent() {
  return { silent: true };
}

function toArray<T>(msg: Msg<T[] | T> | null | undefined): T[] {
  const obj = msg?.obj as unknown;
  if (Array.isArray(obj)) return obj as T[];
  if (obj && typeof obj === 'object' && Array.isArray((obj as { list?: unknown }).list))
    return (obj as { list: T[] }).list;
  return [];
}

async function list<T>(path: string): Promise<{ ok: boolean; items: T[]; msg: string }> {
  const res = await HttpUtil.get<T[]>(`${XRPANEL_API_BASE}${path}`, undefined, silent());
  if (res?.success) return { ok: true, items: toArray(res), msg: '' };
  return { ok: false, items: [], msg: res?.msg || '请求失败' };
}

async function save(path: string, payload: unknown): Promise<Msg> {
  return HttpUtil.post(path, payload, {
    ...silent(),
    headers: { 'Content-Type': 'application/json' },
  });
}

export const xrServersApi = {
  list: () => list<XrServer>('/servers/list'),
  get: (id: number) => HttpUtil.get<XrServer>(`${XRPANEL_API_BASE}/servers/get/${id}`, undefined, silent()),
  create: (input: XrServerInput) => save(`${XRPANEL_API_BASE}/servers/add`, input),
  update: (id: number, input: XrServerInput) =>
    save(`${XRPANEL_API_BASE}/servers/update/${id}`, input),
  remove: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/servers/del/${id}`, undefined, silent()),
  test: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/servers/test/${id}`, undefined, silent()),
  /** 一键开启 BBR+fq（SSH 到该服务器，返回 { bbr, qdisc, alreadyEnabled, log }）。 */
  enableBBR: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/servers/enable-bbr/${id}`, undefined, silent()),
  /** 一键安装 Xray+sing-box（SSH 到该服务器，返回 { xrayVersion, singBoxVersion, log }）。 */
  installCores: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/servers/install-cores/${id}`, undefined, silent()),
  /** 服务端挑空闲监听端口（避开该服务器已有规则端口），返回 { port }。 */
  randomPort: (serverId: number) =>
    HttpUtil.get<{ port: number }>(
      `${XRPANEL_API_BASE}/servers/randomPort/${serverId}`,
      undefined,
      silent(),
    ),
};

export const xrRelayConfigApi = {
  get: () =>
    HttpUtil.get<XrRelayConfig>(`${XRPANEL_API_BASE}/relay-config/get`, undefined, silent()),
  set: (input: { autoReplace?: boolean; displayAddressOverride?: string; panelDomain?: string }) =>
    save(`${XRPANEL_API_BASE}/relay-config/set`, input),
};

export interface XrProbeResult {
  binaryPath: string;
  core: string;
  staleUnits?: string[];
  warnings?: string[];
}

export const xrRemoteInboundsApi = {
  list: () => list<XrRemoteInbound>('/remote-inbounds/list'),
  get: (inboundId: number) =>
    HttpUtil.get<XrRemoteInbound>(
      `${XRPANEL_API_BASE}/remote-inbounds/get/${inboundId}`,
      undefined,
      silent(),
    ),
  deploy: (inboundId: number, serverId: number) =>
    save(`${XRPANEL_API_BASE}/remote-inbounds/deploy`, { inboundId, serverId }),
  cancel: (inboundId: number) =>
    HttpUtil.post(
      `${XRPANEL_API_BASE}/remote-inbounds/cancel/${inboundId}`,
      undefined,
      silent(),
    ),
  /** 服务端为新入站随机挑端口（避开已有入站、保留端口与已部署规则端口）。 */
  randomPort: (serverId: number) =>
    HttpUtil.get<{ port: number }>(
      `${XRPANEL_API_BASE}/remote-inbounds/randomPort/${serverId}`,
      undefined,
      silent(),
    ),
  /** 服务端为指定协议组合随机挑端口（同上，组合仍固定端口建议时返回建议值）。 */
  randomPresetPort: (presetId: string, serverId: number) =>
    HttpUtil.get<{ port: number }>(
      `${XRPANEL_API_BASE}/remote-inbounds/randomPresetPort/${presetId}/${serverId}`,
      undefined,
      silent(),
    ),
  /** 部署前预检：目标机的核心二进制 + 未跟踪的残留单元，不部署只检查。 */
  probe: (serverId: number, core?: string) =>
    HttpUtil.get<XrProbeResult>(
      `${XRPANEL_API_BASE}/remote-inbounds/probe/${serverId}${core ? `/${core}` : ''}`,
      undefined,
      silent(),
    ),
  /** 清理目标机上未跟踪的残留 xrpanel-inbound-* 单元，返回 { removed }。 */
  cleanupStale: (serverId: number) =>
    HttpUtil.post<{ removed: string[] }>(
      `${XRPANEL_API_BASE}/remote-inbounds/cleanup-stale/${serverId}`,
      undefined,
      silent(),
    ),
};

export const xrRelayBindingsApi = {
  list: () => list<XrRelayBinding>('/relay-bindings/list'),
  get: (id: number) =>
    HttpUtil.get<XrRelayBinding>(`${XRPANEL_API_BASE}/relay-bindings/get/${id}`, undefined, silent()),
  create: (input: XrRelayBindingInput) =>
    save(`${XRPANEL_API_BASE}/relay-bindings/add`, input),
  update: (id: number, input: XrRelayBindingInput) =>
    save(`${XRPANEL_API_BASE}/relay-bindings/update/${id}`, input),
  remove: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/relay-bindings/del/${id}`, undefined, silent()),
  deploy: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/relay-bindings/deploy/${id}`, undefined, silent()),
  cancel: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/relay-bindings/cancel/${id}`, undefined, silent()),
  /** 更新绑定：已部署的绑定重新应用当前保留端口/DNAT 规则，无需先取消再部署。 */
  refresh: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/relay-bindings/refresh/${id}`, undefined, silent()),
  /** 切换绑定模式：whole（整机中转）<-> tunnel（纯隧道，只留 WireGuard）。 */
  setMode: (id: number, mode: XrBindingMode) =>
    save(`${XRPANEL_API_BASE}/relay-bindings/set-mode/${id}`, { mode }),
};

export const xrEgressesApi = {
  list: () => list<XrEgress>('/egresses/list'),
  get: (id: number) =>
    HttpUtil.get<XrEgress>(`${XRPANEL_API_BASE}/egresses/get/${id}`, undefined, silent()),
  create: (input: XrEgressInput) => save(`${XRPANEL_API_BASE}/egresses/add`, input),
  update: (id: number, input: XrEgressInput) =>
    save(`${XRPANEL_API_BASE}/egresses/update/${id}`, input),
  remove: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/egresses/del/${id}`, undefined, silent()),
  deploy: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/egresses/deploy/${id}`, undefined, silent()),
  cancel: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/egresses/cancel/${id}`, undefined, silent()),
  /** 测试连接：从面板本机经隧道测到该出口的 SOCKS5，返回延迟与握手验证。 */
  test: (id: number) =>
    HttpUtil.post<Socks5TestResult>(`${XRPANEL_API_BASE}/egresses/test/${id}`, undefined, silent()),
};

export const xrMigrationsApi = {
  /** 远程入站原地迁回本机 Xray：body { egressServerId }，返回步骤/检查/日志。 */
  migrate: (inboundId: number, egressServerId: number) =>
    save(`${XRPANEL_API_BASE}/migrations/migrate-inbound/${inboundId}`, { egressServerId }),
  /** 回滚已迁移的入站：恢复远程单元，返回步骤/检查/日志。 */
  rollback: (inboundId: number) =>
    HttpUtil.post<XrMigrationResult>(
      `${XRPANEL_API_BASE}/migrations/rollback-inbound/${inboundId}`,
      undefined,
      silent(),
    ),
  /** 清理已迁移入站的旧远程单元：清理后无法回滚。 */
  cleanup: (serverId: number, inboundId: number) =>
    HttpUtil.post<XrMigrationResult>(
      `${XRPANEL_API_BASE}/migrations/cleanup-inbound/${serverId}/${inboundId}`,
      undefined,
      silent(),
    ),
};

export const xrRelayRulesApi = {
  list: () => list<XrRelayRule>('/relay-rules/list'),
  get: (id: number) =>
    HttpUtil.get<XrRelayRule>(`${XRPANEL_API_BASE}/relay-rules/get/${id}`, undefined, silent()),
  create: (input: XrRelayRuleInput) => save(`${XRPANEL_API_BASE}/relay-rules/add`, input),
  update: (id: number, input: XrRelayRuleInput) =>
    save(`${XRPANEL_API_BASE}/relay-rules/update/${id}`, input),
  remove: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/relay-rules/del/${id}`, undefined, silent()),
  deploy: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/relay-rules/deploy/${id}`, undefined, silent()),
  cancel: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/relay-rules/cancel/${id}`, undefined, silent()),
};

export const xrSocks5Api = {
  list: () => list<XrSocks5Relay>('/socks5-relays/list'),
  get: (id: number) =>
    HttpUtil.get<XrSocks5Relay>(`${XRPANEL_API_BASE}/socks5-relays/get/${id}`, undefined, silent()),
  create: (input: XrSocks5Input) => save(`${XRPANEL_API_BASE}/socks5-relays/add`, input),
  update: (id: number, input: XrSocks5Input) =>
    save(`${XRPANEL_API_BASE}/socks5-relays/update/${id}`, input),
  remove: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/socks5-relays/del/${id}`, undefined, silent()),
  /** 启动 = 部署 SOCKS5 服务 */
  deploy: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/socks5-relays/deploy/${id}`, undefined, silent()),
  /** 停止 = 取消部署并清理 */
  cancel: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/socks5-relays/cancel/${id}`, undefined, silent()),
  /** 测试连接：从中转机测到落地 SOCKS5 的连通性，返回延迟（毫秒） */
  test: (input: XrSocks5Input) =>
    HttpUtil.post<Socks5TestResult>(`${XRPANEL_API_BASE}/socks5-relays/test`, input, {
      ...silent(),
      // 必须显式声明 JSON：不声明时 http-init 默认按表单编码发送，
      // 后端 ShouldBindJSON 会报 invalid character 'r'（body 以 relayId= 开头）。
      headers: { 'Content-Type': 'application/json' },
    }),
};

export interface Socks5TestResult {
  reachable: boolean;
  /** 从中转机到落地 SOCKS5 的 TCP 建连耗时（毫秒） */
  latencyMs: number;
  /** 是否验证了 SOCKS5 握手/认证（中转机上有 python3 时才验证） */
  handshake: boolean;
  message: string;
}

export const xrNginxApi = {
  list: () => list<XrNginxProxy>('/nginx-proxies/list'),
  get: (id: number) =>
    HttpUtil.get<XrNginxProxy>(`${XRPANEL_API_BASE}/nginx-proxies/get/${id}`, undefined, silent()),
  create: (input: XrNginxProxyInput) => save(`${XRPANEL_API_BASE}/nginx-proxies/add`, input),
  update: (id: number, input: XrNginxProxyInput) =>
    save(`${XRPANEL_API_BASE}/nginx-proxies/update/${id}`, input),
  remove: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/nginx-proxies/del/${id}`, undefined, silent()),
  /** 一键部署：后端生成站点配置并下发、reload Nginx */
  deploy: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/nginx-proxies/deploy/${id}`, undefined, silent()),
  cancel: (id: number) =>
    HttpUtil.post(`${XRPANEL_API_BASE}/nginx-proxies/cancel/${id}`, undefined, silent()),
};

/** 客户端备用随机端口（20000–39999，避开已用端口）；首选服务端接口。 */
export function randomRelayPort(used: Iterable<number>): number {
  const taken = new Set(used);
  for (let i = 0; i < 200; i++) {
    const port = 20000 + Math.floor(Math.random() * 20000);
    if (!taken.has(port)) return port;
  }
  return 20000 + Math.floor(Math.random() * 20000);
}

/** “3500, 11809” / “3500 51820” 这类输入解析为端口号数组（展示用）。 */
export function parsePortList(raw: string): number[] {
  const out: number[] = [];
  for (const part of (raw || '').split(/[^0-9]+/)) {
    if (!part) continue;
    const n = Number(part);
    if (Number.isInteger(n) && n >= 1 && n <= 65535 && !out.includes(n)) out.push(n);
  }
  return out.sort((a, b) => a - b);
}

export function formatDateTime(value?: string | number | null): string {
  if (!value) return '-';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toLocaleString();
}
