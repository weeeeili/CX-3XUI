import { describe, expect, it } from 'vitest';

import {
  bindingMode,
  bindingModeLabel,
  xrDeployStatusLabel,
} from '@/api/xrpanel';
import {
  buildXrInboundWirePayload,
  type XrInboundPayloadOptions,
} from '@/lib/xray/inbound-egress-payload';
import type { WireInboundPayload } from '@/lib/xray/inbound-form-adapter';

function basePayload(): WireInboundPayload {
  return {
    up: 0,
    down: 0,
    total: 0,
    remark: 'HK-1',
    enable: true,
    expiryTime: 0,
    trafficReset: 'never',
    trafficResetDay: 1,
    preserveClientTraffic: false,
    lastTrafficResetTime: 0,
    listen: '',
    port: 21858,
    protocol: 'vless',
    settings: '{}',
    streamSettings: '',
    sniffing: '',
    tag: 'in-21858',
    shareAddrStrategy: 'listen',
    shareAddr: '',
    subSortIndex: 1,
    excludeFromSub: false,
    disableFlow: false,
  };
}

function opts(partial: Partial<XrInboundPayloadOptions>): XrInboundPayloadOptions {
  return {
    mode: 'add',
    xrTargetServerId: 0,
    xrEgressServerId: 0,
    isRemoteInbound: false,
    ...partial,
  };
}

describe('buildXrInboundWirePayload', () => {
  it('新建本地入站：始终带 xrEgressServerId', () => {
    const payload = buildXrInboundWirePayload(basePayload(), opts({ xrEgressServerId: 2 }));
    expect(payload).toMatchObject({ xrEgressServerId: 2 });
    expect(payload).not.toHaveProperty('xrTargetServerId');
  });

  it('新建本地入站直出：带 xrEgressServerId: 0', () => {
    const payload = buildXrInboundWirePayload(basePayload(), opts({ xrEgressServerId: 0 }));
    expect(payload).toMatchObject({ xrEgressServerId: 0 });
  });

  it('新建部署到远程：只带 xrTargetServerId，不带 xrEgressServerId', () => {
    const payload = buildXrInboundWirePayload(
      basePayload(),
      opts({ xrTargetServerId: 2, xrEgressServerId: 2 }),
    );
    expect(payload).toMatchObject({ xrTargetServerId: 2 });
    expect(payload).not.toHaveProperty('xrEgressServerId');
  });

  it('编辑本地入站：带已存的 xrEgressServerId', () => {
    const payload = buildXrInboundWirePayload(
      basePayload(),
      opts({ mode: 'edit', xrEgressServerId: 2 }),
    );
    expect(payload).toMatchObject({ xrEgressServerId: 2 });
  });

  it('编辑已迁移入站：带 xrEgressServerId', () => {
    const payload = buildXrInboundWirePayload(
      basePayload(),
      opts({ mode: 'edit', xrEgressServerId: 2, isRemoteInbound: false }),
    );
    expect(payload).toMatchObject({ xrEgressServerId: 2 });
  });

  it('编辑远程入站：不带 xrEgressServerId', () => {
    const payload = buildXrInboundWirePayload(
      basePayload(),
      opts({ mode: 'edit', xrEgressServerId: 2, isRemoteInbound: true }),
    );
    expect(payload).not.toHaveProperty('xrEgressServerId');
    expect(payload).not.toHaveProperty('xrTargetServerId');
  });
});

describe('bindingMode', () => {
  it('老行无 mode 时按整机中转处理', () => {
    const b = { id: 1, relayId: 1, landingId: 2, wgPort: 51820, tunnelSubnet: '', status: 'deployed' as const };
    expect(bindingMode(b)).toBe('whole');
    expect(bindingModeLabel(b)).toBe('整机中转');
  });

  it('tunnel 行显示纯隧道', () => {
    const b = { id: 1, relayId: 1, landingId: 2, wgPort: 51820, tunnelSubnet: '', mode: 'tunnel' as const, status: 'deployed' as const };
    expect(bindingMode(b)).toBe('tunnel');
    expect(bindingModeLabel(b)).toBe('纯隧道');
  });
});

describe('xrDeployStatusLabel', () => {
  it('migrated 显示为已迁移', () => {
    expect(xrDeployStatusLabel('migrated')).toBe('已迁移');
    expect(xrDeployStatusLabel('pending')).toBe('待部署');
    expect(xrDeployStatusLabel('deployed')).toBe('已部署');
    expect(xrDeployStatusLabel('failed')).toBe('部署失败');
    expect(xrDeployStatusLabel('disabled')).toBe('已禁用');
  });
});
