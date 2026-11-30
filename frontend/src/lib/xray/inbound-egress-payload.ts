// 集中式 Xray：入站保存时出口字段的组装规则。
// 后端 UpdateInbound 是逐字段拷贝，wirePayload 里漏了 xrEgressServerId
// 就会把出口清零，所以本地入站（新建本机 / 编辑本地或已迁移）必须始终带上；
// 远程目标（新建部署到远程服务器 / 编辑远程入站）则不带该字段。
import type { WireInboundPayload } from './inbound-form-adapter';

export interface XrInboundPayloadOptions {
  mode: 'add' | 'edit';
  /** 新建时部署到的服务器：0 = 面板本机，>0 = 远程服务器。 */
  xrTargetServerId: number;
  /** 所选出口服务器 id：0 = 直出。 */
  xrEgressServerId: number;
  /** 编辑模式下该入站是否仍跑在远程（远程行 status 为 deployed/pending/failed）。 */
  isRemoteInbound: boolean;
}

export function buildXrInboundWirePayload(
  payload: WireInboundPayload,
  opts: XrInboundPayloadOptions,
): WireInboundPayload & { xrTargetServerId?: number; xrEgressServerId?: number } {
  if (opts.mode === 'add' && opts.xrTargetServerId > 0) {
    return { ...payload, xrTargetServerId: opts.xrTargetServerId };
  }
  if (opts.isRemoteInbound) return payload;
  return { ...payload, xrEgressServerId: opts.xrEgressServerId };
}
