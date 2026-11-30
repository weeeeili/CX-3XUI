// 集中式 Xray 迁移弹窗：把一台远程入站原地迁回本机 Xray，流量改经
// 所选出口服务器出。迁移后远程行状态为“已迁移”，旧远程单元留着当
// 回滚；回滚恢复远程单元，清理旧单元后无法回滚。
// 每次操作后都展示后端返回的步骤 / 检查 / 日志，并通知父级刷新
// 远程行列表与入站列表。
import { useEffect, useMemo, useState } from 'react';
import { Button, Modal, Select, Space, Typography, message } from 'antd';
import {
  xrDeployStatusLabel,
  xrEgressesApi,
  xrMigrationsApi,
  xrServersApi,
  type XrEgress,
  type XrMigrationResult,
  type XrRemoteInbound,
  type XrServer,
} from '@/api/xrpanel';
import type { DBInboundRecord } from './types';

interface MigrateInboundModalProps {
  open: boolean;
  record: DBInboundRecord | null;
  /** 该入站的远程行（没有 = 本地入站，不应打开本弹窗）。 */
  remoteRow?: XrRemoteInbound;
  onClose: () => void;
  /** 每次操作成功后刷新远程行列表与入站列表。 */
  onDone: () => void;
}

export default function MigrateInboundModal({
  open,
  record,
  remoteRow,
  onClose,
  onDone,
}: MigrateInboundModalProps) {
  const [messageApi, contextHolder] = message.useMessage();
  const [servers, setServers] = useState<XrServer[]>([]);
  const [egresses, setEgresses] = useState<XrEgress[]>([]);
  const [egressServerId, setEgressServerId] = useState(0);
  const [result, setResult] = useState<XrMigrationResult | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const deployedEgresses = useMemo(
    () => egresses.filter((e) => e.status === 'deployed'),
    [egresses],
  );
  const egressOptions = useMemo(
    () =>
      deployedEgresses.map((e) => {
        const s = servers.find((sv) => sv.id === e.serverId);
        return {
          value: e.serverId,
          label: s ? `${s.name} (${s.address})` : `#${e.serverId}`,
        };
      }),
    [deployedEgresses, servers],
  );
  const isMigrated = remoteRow?.status === 'migrated';

  // 打开时拉服务器与出口列表；默认选中该入站当前远程目标服务器
  // 的出口（没有已部署的出口时默认第一个已部署的出口）。
  useEffect(() => {
    if (!open) return;
    setResult(null);
    let cancelled = false;
    void (async () => {
      const [s, e] = await Promise.all([xrServersApi.list(), xrEgressesApi.list()]);
      if (cancelled) return;
      if (s.ok) setServers(s.items);
      if (e.ok) {
        setEgresses(e.items);
        const deployed = e.items.filter((x) => x.status === 'deployed');
        const current = deployed.find((x) => x.serverId === remoteRow?.serverId);
        setEgressServerId(current?.serverId ?? deployed[0]?.serverId ?? 0);
      }
    })();
    return () => {
      cancelled = true;
    };
    /* eslint-disable-next-line react-hooks/exhaustive-deps */
  }, [open, record?.id]);

  async function runOp(
    key: string,
    fn: () => Promise<{ success?: boolean; msg?: string; obj?: unknown } | null>,
  ) {
    setBusy(key);
    try {
      const msg = await fn();
      if (msg?.success) {
        const res = msg.obj as XrMigrationResult | null;
        if (res) setResult(res);
        messageApi.success('操作成功');
        onDone();
      } else {
        messageApi.error(msg?.msg || '操作失败：后端未就绪或请求失败');
      }
    } finally {
      setBusy(null);
    }
  }

  const title = record ? `迁移到本地 — ${record.remark || `#${record.id}`}` : '迁移到本地';

  return (
    <Modal
      open={open}
      title={title}
      width={720}
      destroyOnHidden
      onCancel={onClose}
      footer={[
        <Button key="close" onClick={onClose}>
          关闭
        </Button>,
        <Button
          key="rollback"
          disabled={!isMigrated}
          loading={busy === 'rollback'}
          onClick={() =>
            record &&
            void runOp('rollback', () => xrMigrationsApi.rollback(record.id))
          }
        >
          回滚
        </Button>,
        <Button
          key="cleanup"
          danger
          disabled={!isMigrated}
          loading={busy === 'cleanup'}
          onClick={() => {
            if (!record || !remoteRow) return;
            Modal.confirm({
              title: '清理旧远程单元？',
              content:
                '将删除落地机上的旧入站单元，清理后无法回滚；请先确认迁移后的节点能正常连接。',
              okText: '清理',
              okType: 'danger',
              cancelText: '取消',
              onOk: () =>
                runOp('cleanup', () =>
                  xrMigrationsApi.cleanup(remoteRow.serverId, record.id),
                ),
            });
          }}
        >
          清理旧单元
        </Button>,
        <Button
          key="migrate"
          type="primary"
          disabled={!record || !egressServerId}
          loading={busy === 'migrate'}
          onClick={() =>
            record &&
            void runOp('migrate', () => xrMigrationsApi.migrate(record.id, egressServerId))
          }
        >
          开始迁移
        </Button>,
      ]}
    >
      {contextHolder}
      <Space direction="vertical" style={{ width: '100%' }} size="middle">
        <Typography.Paragraph style={{ marginBottom: 0 }}>
          当前远程状态：{remoteRow ? xrDeployStatusLabel(remoteRow.status) : '未知'}
          {remoteRow ? `（目标服务器 #${remoteRow.serverId}）` : ''}
          。迁移后入站跑在本机 Xray 上，流量经所选出口服务器出；订阅地址与端口不变，手机不用改。
        </Typography.Paragraph>
        <Select
          aria-label="出口服务器"
          style={{ width: '100%' }}
          placeholder="选择出口服务器（只列已部署的出口）"
          value={egressServerId || undefined}
          onChange={(v) => setEgressServerId(Number(v) || 0)}
          options={egressOptions}
          notFoundContent="暂无已部署的出口，请先到“服务器集中管理”里新建并部署出口"
        />
        {result && (
          <div>
            <Typography.Title level={5} style={{ marginTop: 0 }}>
              迁移结果 — {result.inboundRemark || `#${result.inboundId}`}
              {result.egressServerName ? `（出口：${result.egressServerName}）` : ''}
            </Typography.Title>
            {result.steps.length > 0 && (
              <>
                <Typography.Text strong>步骤</Typography.Text>
                <ul style={{ marginBottom: 8 }}>
                  {result.steps.map((s, i) => (
                    <li key={i}>{s}</li>
                  ))}
                </ul>
              </>
            )}
            {result.checks && result.checks.length > 0 && (
              <>
                <Typography.Text strong>检查</Typography.Text>
                <ul style={{ marginBottom: 8 }}>
                  {result.checks.map((c, i) => (
                    <li key={i}>{c}</li>
                  ))}
                </ul>
              </>
            )}
            <Typography.Text strong>日志</Typography.Text>
            <pre
              style={{
                maxHeight: 320,
                overflow: 'auto',
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-all',
                margin: '4px 0 0',
              }}
            >
              {result.log || '（无日志）'}
            </pre>
          </div>
        )}
      </Space>
    </Modal>
  );
}
