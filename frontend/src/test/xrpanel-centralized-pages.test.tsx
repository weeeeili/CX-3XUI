import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';

import RelayPage from '@/pages/xrpanel/RelayPage';
import MigrateInboundModal from '@/pages/inbounds/list/MigrateInboundModal';
import {
  xrEgressesApi,
  xrMigrationsApi,
  xrRelayBindingsApi,
  xrRelayConfigApi,
  xrRelayRulesApi,
  xrServersApi,
  type XrRelayBinding,
  type XrRemoteInbound,
} from '@/api/xrpanel';
import type { DBInboundRecord } from '@/pages/inbounds/list/types';

import { renderWithProviders } from './test-utils';

vi.mock('@/api/queries/useAllSettings', () => ({
  useAllSettings: () => ({ allSetting: {} }),
}));

afterEach(() => {
  vi.clearAllMocks();
});

const servers = [
  { id: 1, name: 'zoro', address: '72.249.207.160', sshPort: 11809, username: 'root', reservedPorts: '3500', passwordConfigured: true },
  { id: 2, name: 'greencloud', address: '96.9.228.8', sshPort: 22, username: 'root', reservedPorts: '', passwordConfigured: true },
];

describe('MigrateInboundModal', () => {
  const record: DBInboundRecord = {
    id: 4,
    enable: true,
    remark: 'HK-1',
    subSortIndex: 1,
    port: 21858,
    protocol: 'vless',
    up: 0,
    down: 0,
    total: 0,
    expiryTime: 0,
    _expiryTime: null,
    settings: {},
    streamSettings: {},
  };
  const remoteRow: XrRemoteInbound = { id: 1, inboundId: 4, serverId: 2, core: 'xray', status: 'deployed' };

  function renderModal(remote: XrRemoteInbound = remoteRow) {
    vi.spyOn(xrServersApi, 'list').mockResolvedValue({ ok: true, items: servers, msg: '' });
    vi.spyOn(xrEgressesApi, 'list').mockResolvedValue({
      ok: true,
      items: [
        { id: 1, serverId: 2, socksPort: 1080, username: 'egress', status: 'deployed' as const },
      ],
      msg: '',
    });
    const onDone = vi.fn();
    renderWithProviders(
      <MigrateInboundModal
        open
        record={record}
        remoteRow={remote}
        onClose={() => {}}
        onDone={onDone}
      />,
    );
    return { onDone };
  }

  it('默认选中当前远程目标服务器的出口，迁移后展示 steps/checks/log', async () => {
    vi.spyOn(xrMigrationsApi, 'migrate').mockResolvedValue({
      success: true,
      msg: '',
      obj: {
        inboundId: 4,
        inboundRemark: 'HK-1',
        egressServerId: 2,
        egressServerName: 'greencloud',
        steps: ['已切换为本机 Xray', '已注入出口路由'],
        checks: ['订阅地址不变'],
        log: 'migrate log line',
      },
    } as never);
    const { onDone } = renderModal();

    // 默认选中 greencloud 的出口（当前远程目标服务器）。
    expect(await screen.findByText('greencloud (96.9.228.8)')).toBeTruthy();
    // 未迁移时回滚 / 清理不可用。
    expect((screen.getByRole('button', { name: '回 滚' }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole('button', { name: '清理旧单元' }) as HTMLButtonElement).disabled).toBe(true);

    fireEvent.click(screen.getByRole('button', { name: '开始迁移' }));

    await waitFor(() => {
      expect(xrMigrationsApi.migrate).toHaveBeenCalledWith(4, 2);
    });
    expect(await screen.findByText('已切换为本机 Xray')).toBeTruthy();
    expect(screen.getByText('已注入出口路由')).toBeTruthy();
    expect(screen.getByText('订阅地址不变')).toBeTruthy();
    expect(screen.getByText('migrate log line')).toBeTruthy();
    expect(onDone).toHaveBeenCalled();
  });

  it('已迁移时回滚与清理旧单元可用', async () => {
    renderModal({ ...remoteRow, status: 'migrated' });
    expect(await screen.findByText('greencloud (96.9.228.8)')).toBeTruthy();
    expect(screen.getByText(/当前远程状态：已迁移/)).toBeTruthy();
    expect((screen.getByRole('button', { name: '回 滚' }) as HTMLButtonElement).disabled).toBe(false);
    expect((screen.getByRole('button', { name: '清理旧单元' }) as HTMLButtonElement).disabled).toBe(false);

    vi.spyOn(xrMigrationsApi, 'rollback').mockResolvedValue({
      success: true,
      msg: '',
      obj: { inboundId: 4, inboundRemark: 'HK-1', steps: ['已恢复远程单元'], log: 'rollback log' },
    } as never);
    fireEvent.click(screen.getByRole('button', { name: '回 滚' }));
    await waitFor(() => {
      expect(xrMigrationsApi.rollback).toHaveBeenCalledWith(4);
    });
    expect(await screen.findByText('已恢复远程单元')).toBeTruthy();

    // 清理旧单元要点 confirm：确认后才调接口。
    vi.spyOn(xrMigrationsApi, 'cleanup').mockResolvedValue({
      success: true,
      msg: '',
      obj: { inboundId: 4, inboundRemark: 'HK-1', steps: ['已删除旧单元'], log: 'cleanup log' },
    } as never);
    fireEvent.click(screen.getByRole('button', { name: '清理旧单元' }));
    await waitFor(() => {
      expect(document.querySelector('.ant-modal-confirm')).not.toBeNull();
    });
    const confirmModal = document.querySelector('.ant-modal-confirm') as HTMLElement;
    expect(within(confirmModal).getByText(/清理后无法回滚/)).toBeTruthy();
    expect(xrMigrationsApi.cleanup).not.toHaveBeenCalled();
    fireEvent.click(within(confirmModal).getByText('清 理'));
    await waitFor(() => {
      expect(xrMigrationsApi.cleanup).toHaveBeenCalledWith(2, 4);
    });
    expect(await screen.findByText('已删除旧单元')).toBeTruthy();
  });
});

describe('RelayPage 模式切换', () => {
  function renderRelay(binding: XrRelayBinding) {
    vi.spyOn(xrServersApi, 'list').mockResolvedValue({ ok: true, items: servers, msg: '' });
    vi.spyOn(xrRelayBindingsApi, 'list').mockResolvedValue({
      ok: true,
      items: [binding],
      msg: '',
    });
    vi.spyOn(xrRelayRulesApi, 'list').mockResolvedValue({ ok: true, items: [], msg: '' });
    vi.spyOn(xrRelayConfigApi, 'get').mockResolvedValue({
      success: true,
      msg: '',
      obj: { autoReplace: true, displayAddressOverride: '', panelDomain: '' },
    } as never);
    vi.spyOn(xrRelayBindingsApi, 'setMode').mockResolvedValue({
      success: true,
      msg: '',
      obj: binding,
    } as never);
    return renderWithProviders(
      <MemoryRouter>
        <RelayPage />
      </MemoryRouter>,
    );
  }

  const wholeBinding: XrRelayBinding = {
    id: 3,
    relayId: 1,
    landingId: 2,
    wgPort: 51820,
    tunnelSubnet: '10.99.0.0/24',
    mode: 'whole',
    status: 'deployed',
    deployedAt: 1790000000000,
  };

  it('整机中转且已部署：确认后调 setMode 切为纯隧道', async () => {
    renderRelay(wholeBinding);
    expect(await screen.findByText('整机中转')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: '切换为纯隧道' }));
    // confirm 警告：要求先迁移完远程入站。
    expect(
      await screen.findByText(/请先把该落地机的远程入站全部迁移完/),
    ).toBeTruthy();
    const confirmModal = document.querySelector('.ant-modal-confirm') as HTMLElement;
    fireEvent.click(within(confirmModal).getByText('切换为纯隧道'));

    await waitFor(() => {
      expect(xrRelayBindingsApi.setMode).toHaveBeenCalledWith(3, 'tunnel');
    });
  });

  it('纯隧道：直接调 setMode 切回整机中转', async () => {
    renderRelay({ ...wholeBinding, mode: 'tunnel' });
    expect(await screen.findByText('纯隧道')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: '切换回整机中转' }));

    await waitFor(() => {
      expect(xrRelayBindingsApi.setMode).toHaveBeenCalledWith(3, 'whole');
    });
    expect(document.querySelector('.ant-modal-confirm')).toBeNull();
  });
});
