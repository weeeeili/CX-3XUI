import { describe, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor } from '@testing-library/react';

import InboundFormModal from '@/pages/inbounds/form/InboundFormModal';
import { DBInbound } from '@/models/dbinbound';
import { HttpUtil } from '@/utils';

import { renderWithProviders } from './test-utils';

const { messageError } = vi.hoisted(() => ({ messageError: vi.fn() }));

vi.mock('antd', async (importOriginal) => {
  const actual = await importOriginal<typeof import('antd')>();
  return {
    ...actual,
    message: {
      ...actual.message,
      useMessage: () => [{ error: messageError, success: vi.fn() }, null],
    },
  };
});

function primaryButton(): HTMLElement {
  const button = document.querySelector('.ant-modal-footer .ant-btn-primary');
  if (!button) throw new Error('Primary modal button not found');
  return button as HTMLElement;
}

function localVlessInbound(xrEgressServerId: number) {
  return new DBInbound({
    id: 42,
    port: 41234,
    listen: '',
    protocol: 'vless',
    remark: 'local vless',
    enable: true,
    settings: { clients: [], decryption: 'none', encryption: 'none', fallbacks: [] },
    streamSettings: {
      network: 'tcp',
      security: 'none',
      tcpSettings: { header: { type: 'none' } },
    },
    sniffing: { enabled: false },
    nodeId: null,
    shareAddrStrategy: 'listen',
    shareAddr: '',
    xrEgressServerId,
  });
}

describe('InboundFormModal 集中式 Xray 出口', () => {
  it('编辑本地入站：保存时 wirePayload 带已存的 xrEgressServerId', async () => {
    const post = vi.mocked(HttpUtil.post);
    post.mockClear();
    renderWithProviders(
      <InboundFormModal
        open
        mode="edit"
        dbInbound={localVlessInbound(7)}
        dbInbounds={[localVlessInbound(7)]}
        availableNodes={[]}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    );
    await act(async () => {});

    fireEvent.click(primaryButton());

    await waitFor(() => {
      expect(post).toHaveBeenCalledWith(
        '/panel/api/inbounds/update/42',
        expect.objectContaining({ xrEgressServerId: 7 }),
      );
    });
  });

  it('新建本地入站：保存时 wirePayload 带 xrEgressServerId（默认直出 0）', async () => {
    const post = vi.mocked(HttpUtil.post);
    post.mockClear();
    renderWithProviders(
      <InboundFormModal
        open
        mode="add"
        dbInbound={null}
        dbInbounds={[]}
        availableNodes={[]}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    );
    await act(async () => {});

    fireEvent.click(primaryButton());

    await waitFor(() => {
      expect(post).toHaveBeenCalledWith(
        '/panel/api/inbounds/add',
        expect.objectContaining({ xrEgressServerId: 0 }),
      );
    });
  });

  it('编辑本地入站：表单里有“出口”下拉', async () => {
    renderWithProviders(
      <InboundFormModal
        open
        mode="edit"
        dbInbound={localVlessInbound(0)}
        dbInbounds={[localVlessInbound(0)]}
        availableNodes={[]}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    );
    // 远程行查询是异步的：本地入站无远程行，查到后才显示“出口”下拉。
    expect(await screen.findByText('出口')).toBeTruthy();
    expect(screen.getByText('直出（从面板本机出）')).toBeTruthy();
  });
});
