// XRPanel 协议组合一键选用：选一个组合，自动填协议 / 传输 / 安全 / 端口建议，点保存即可。
// 注意：
// - 3x-ui 里 Hysteria 协议即 Hysteria2（Xray 的 Hysteria2 传输），由 sing-box 承载；
//   这里只填表单，实际 Hysteria2 节点由后端 sing-box 提供，证书未就绪时不可用。
// - Vision（xtls-rprx-vision）是客户端 flow，不在入站表单里填，见组合提示。
// - TLS / Reality 组合需要证书或密钥：表单用 onSecurityChange 播种默认配置，
//   用户仍需在「安全」页签确认证书 / Reality 目标站；未就绪时表单顶部红色提示。
export interface ProtocolPreset {
  id: string;
  label: string;
  protocol: string;
  network: string;
  security: 'none' | 'tls' | 'reality';
  /** 端口建议（与后端预置一致，如 SS2022 建议 8388） */
  port: number;
  /** 选组合时不使用 port，改为随机生成 20000–39999 的空闲端口（避开
   * 已有入站、保留端口与已部署规则端口）。后端 BuildInbound 与前端
   * applyPreset 都走这条规则，前后端一致。 */
  randomPort?: boolean;
  hint: string;
  /** 走 sing-box，需后端 sing-box 支持 */
  singbox?: boolean;
  /** 需要证书 / 密钥，未就绪时链接不可用 */
  needsCert: boolean;
}

export const PROTOCOL_PRESETS: ProtocolPreset[] = [
  {
    id: 'vless-reality-vision',
    label: 'VLESS + Reality + Vision',
    protocol: 'vless',
    network: 'tcp',
    security: 'reality',
    port: 443,
    randomPort: true,
    hint: '客户端 flow 选 xtls-rprx-vision；Reality 目标站与密钥在「安全」页签确认；端口随机生成，不再固定 443。',
    needsCert: true,
  },
  {
    id: 'vless-ws-tls',
    label: 'VLESS + WS + TLS',
    protocol: 'vless',
    network: 'ws',
    security: 'tls',
    port: 443,
    randomPort: true,
    hint: 'WebSocket + TLS，需面板证书；路径在「传输」页签确认；端口随机生成，不再固定 443。',
    needsCert: true,
  },
  {
    id: 'vless-xhttp-reality',
    label: 'VLESS + XHTTP + Reality',
    protocol: 'vless',
    network: 'xhttp',
    security: 'reality',
    port: 443,
    randomPort: true,
    hint: 'XHTTP + Reality，适合 CDN 前置；Reality 目标站与密钥在「安全」页签确认；端口随机生成，不再固定 443。',
    needsCert: true,
  },
  {
    id: 'vmess-ws-tls',
    label: 'VMess + WS + TLS',
    protocol: 'vmess',
    network: 'ws',
    security: 'tls',
    port: 443,
    randomPort: true,
    hint: 'WebSocket + TLS，需面板证书；路径在「传输」页签确认；端口随机生成，不再固定 443。',
    needsCert: true,
  },
  {
    id: 'trojan-tls',
    label: 'Trojan + TLS',
    protocol: 'trojan',
    network: 'tcp',
    security: 'tls',
    port: 443,
    randomPort: true,
    hint: 'Trojan + TLS，需面板证书；密码在「协议」页签确认；端口随机生成，不再固定 443。',
    needsCert: true,
  },
  {
    id: 'ss2022',
    label: 'Shadowsocks 2022',
    protocol: 'shadowsocks',
    network: 'tcp',
    security: 'none',
    port: 8388,
    randomPort: true,
    hint: '加密方式 2022-blake3-aes-128-gcm；端口随机生成，不再固定 8388，可改；无需证书。',
    needsCert: false,
  },
  {
    id: 'hysteria2',
    label: 'Hysteria2（sing-box）',
    protocol: 'hysteria',
    network: 'hysteria',
    security: 'tls',
    port: 443,
    randomPort: true,
    hint: 'Hysteria2 由 sing-box 承载，需 TLS 证书；密码与带宽在「协议」页签确认；端口随机生成，不再固定 443。',
    singbox: true,
    needsCert: true,
  },
];

export function findPreset(id: string): ProtocolPreset | undefined {
  return PROTOCOL_PRESETS.find((p) => p.id === id);
}
