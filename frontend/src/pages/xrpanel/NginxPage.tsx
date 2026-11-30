// XRPanel Nginx：反向代理条目管理（后端 internal/xrpanel，路由 /nginx-proxies）。
// 每条代理 = 一个域名 → 一个上游，后端部署时生成 Nginx server 块并下发、reload。
// 证书状态：启用 TLS 但未填证书/密钥路径时红色提示“证书未就绪，链接不可用”，
// 该条目的一键部署禁用。分流预览即代理列表本身：不同域名/上游对应面板、订阅、
// 节点 WS / XHTTP；后端站点配置为 location / 全量代理 + Upgrade 透传，
// WS 与 XHTTP 走同一上游，按路径分流需后端扩展（此处不虚构）。
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Button,
  Card,
  Form,
  Input,
  InputNumber,
  Modal,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd';
import { DeleteOutlined, EditOutlined, PlusOutlined } from '@ant-design/icons';
import XrPanelPageShell from './XrPanelPageShell';
import {
  formatDateTime,
  xrNginxApi,
  xrServersApi,
  type XrDeployStatus,
  type XrNginxProxy,
  type XrNginxProxyInput,
  type XrServer,
} from '@/api/xrpanel';

function statusTag(status: XrDeployStatus) {
  switch (status) {
    case 'deployed':
      return <Tag color="green">已部署</Tag>;
    case 'failed':
      return <Tag color="red">部署失败</Tag>;
    case 'disabled':
      return <Tag>已禁用</Tag>;
    default:
      return <Tag color="orange">待部署</Tag>;
  }
}

/** 证书是否就绪：启用 TLS 时必须同时配好证书与密钥路径。 */
function certReady(p: XrNginxProxy): boolean | null {
  if (!p.enableTls) return null;
  return !!(p.certPath && p.keyPath);
}

export default function NginxPage() {
  const [messageApi, contextHolder] = message.useMessage();
  const [servers, setServers] = useState<XrServer[]>([]);
  const [proxies, setProxies] = useState<XrNginxProxy[]>([]);
  const [loading, setLoading] = useState(true);
  const [backendReady, setBackendReady] = useState<boolean | null>(null);
  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<XrNginxProxy | null>(null);
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [logOpen, setLogOpen] = useState(false);
  const [logTitle, setLogTitle] = useState('');
  const [logText, setLogText] = useState('');
  const [logLoading, setLogLoading] = useState(false);
  const [form] = Form.useForm();

  const serverName = useCallback(
    (id: number) => {
      if (!id) return '面板本机';
      const s = servers.find((x) => x.id === id);
      return s ? `${s.name} (${s.address})` : `#${id}`;
    },
    [servers],
  );
  const serverOptions = useMemo(
    () => [
      { value: 0, label: '面板本机' },
      ...servers.map((s) => ({ value: s.id, label: `${s.name} (${s.address})` })),
    ],
    [servers],
  );

  const refresh = useCallback(async () => {
    setLoading(true);
    const [s, p] = await Promise.all([xrServersApi.list(), xrNginxApi.list()]);
    setServers(s.items);
    setProxies(p.items);
    setBackendReady(s.ok && p.ok);
    setLoading(false);
  }, []);

  // 初次加载：await 后再 setState（直接调 refresh 会在 effect 内同步 setState，触发 lint）。
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const [s, p] = await Promise.all([xrServersApi.list(), xrNginxApi.list()]);
      if (cancelled) return;
      setServers(s.items);
      setProxies(p.items);
      setBackendReady(s.ok && p.ok);
      setLoading(false);
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  async function runBusy(key: string, fn: () => Promise<{ success?: boolean; msg?: string } | null>) {
    setBusyId(key);
    try {
      const msg = await fn();
      if (msg?.success) {
        messageApi.success('操作成功');
        await refresh();
      } else {
        messageApi.error(msg?.msg || '操作失败：后端未就绪或请求失败');
      }
    } finally {
      setBusyId(null);
    }
  }

  // 部署日志没有独立接口，日志存在行记录的 log 字段里：打开时用 get/:id 取最新行。
  async function openLog(row: XrNginxProxy) {
    setLogTitle(`Nginx 代理 #${row.id}（${row.domain}）部署日志`);
    setLogOpen(true);
    setLogLoading(true);
    setLogText('');
    try {
      const msg = await xrNginxApi.get(row.id);
      const fresh = (msg?.obj as { log?: string } | null)?.log;
      const text = msg?.success ? fresh || row.log || '' : row.log || '';
      setLogText(text || '（无日志）');
    } finally {
      setLogLoading(false);
    }
  }

  function openAdd() {
    setEditing(null);
    form.setFieldsValue({
      serverId: 0,
      name: '',
      domain: '',
      listenPort: 443,
      upstreamAddress: '127.0.0.1',
      upstreamPort: 2053,
      enableTls: true,
      certPath: '',
      keyPath: '',
    });
    setFormOpen(true);
  }

  function openEdit(row: XrNginxProxy) {
    setEditing(row);
    form.setFieldsValue({
      serverId: row.serverId,
      name: row.name,
      domain: row.domain,
      listenPort: row.listenPort,
      upstreamAddress: row.upstreamAddress,
      upstreamPort: row.upstreamPort,
      enableTls: row.enableTls,
      certPath: row.certPath || '',
      keyPath: row.keyPath || '',
    });
    setFormOpen(true);
  }

  async function onSave() {
    const values = await form.validateFields();
    if (values.enableTls && (!values.certPath?.trim() || !values.keyPath?.trim())) {
      messageApi.error('证书未就绪，链接不可用：启用 TLS 时请填写证书与密钥路径（面板共享证书）。');
      return;
    }
    const input: XrNginxProxyInput = {
      serverId: Number(values.serverId) || 0,
      name: values.name.trim(),
      domain: values.domain.trim(),
      listenPort: Number(values.listenPort) || 443,
      upstreamAddress: values.upstreamAddress.trim(),
      upstreamPort: Number(values.upstreamPort),
      enableTls: !!values.enableTls,
      certPath: (values.certPath || '').trim(),
      keyPath: (values.keyPath || '').trim(),
    };
    setSaving(true);
    try {
      const msg = editing
        ? await xrNginxApi.update(editing.id, input)
        : await xrNginxApi.create(input);
      if (msg?.success) {
        messageApi.success(editing ? '代理已更新' : '代理已添加');
        setFormOpen(false);
        await refresh();
      } else {
        messageApi.error(msg?.msg || '保存失败：后端未就绪或请求失败');
      }
    } finally {
      setSaving(false);
    }
  }

  return (
    <XrPanelPageShell
      title="Nginx"
      description="反向代理条目：一个域名 → 一个上游，部署时后端生成 Nginx 站点配置并下发、reload。面板、订阅、节点 WS / XHTTP 靠不同域名/上游分流。"
      backendReady={backendReady}
      backendHint="约定接口 GET /panel/api/xrpanel/nginx-proxies/list 暂未返回数据，待与 XRPanel 后端联调。"
    >
      {contextHolder}
      <Card
        size="small"
        title="Nginx 代理列表"
        style={{ marginBottom: 16 }}
        extra={
          <Button type="primary" icon={<PlusOutlined aria-hidden />} onClick={openAdd}>
            新建代理
          </Button>
        }
      >
        <Table<XrNginxProxy>
          rowKey="id"
          loading={loading}
          dataSource={proxies}
          pagination={false}
          locale={{ emptyText: backendReady === false ? '后端未就绪，暂无数据' : '暂无代理' }}
          columns={[
            { title: '名称', dataIndex: 'name', key: 'name', width: 140 },
            { title: '域名', dataIndex: 'domain', key: 'domain' },
            {
              title: '部署到',
              key: 'server',
              width: 190,
              render: (_v, r) => serverName(r.serverId),
            },
            { title: '监听端口', dataIndex: 'listenPort', key: 'listenPort', width: 90 },
            {
              title: '上游',
              key: 'upstream',
              render: (_v, r) => `${r.upstreamAddress}:${r.upstreamPort}`,
            },
            {
              title: '证书状态',
              key: 'cert',
              width: 150,
              render: (_v, r) => {
                const ready = certReady(r);
                if (ready === null) return <Tag>不启用 TLS</Tag>;
                return ready ? (
                  <Tag color="green">证书已就绪</Tag>
                ) : (
                  <Tag color="red">证书未就绪，链接不可用</Tag>
                );
              },
            },
            { title: '状态', key: 'status', width: 100, render: (_v, r) => statusTag(r.status) },
            {
              title: '已部署时间',
              key: 'deployedAt',
              width: 170,
              render: (_v, r) => formatDateTime(r.deployedAt),
            },
            {
              title: '操作',
              key: 'actions',
              width: 300,
              render: (_v, r) => (
                <Space wrap>
                  <Button
                    size="small"
                    type="primary"
                    loading={busyId === `nginx-deploy-${r.id}`}
                    disabled={r.status === 'deployed' || certReady(r) === false}
                    onClick={() => void runBusy(`nginx-deploy-${r.id}`, () => xrNginxApi.deploy(r.id))}
                  >
                    一键部署
                  </Button>
                  <Button
                    size="small"
                    danger
                    loading={busyId === `nginx-cancel-${r.id}`}
                    disabled={r.status !== 'deployed'}
                    onClick={() => void runBusy(`nginx-cancel-${r.id}`, () => xrNginxApi.cancel(r.id))}
                  >
                    取消部署
                  </Button>
                  <Button size="small" onClick={() => void openLog(r)}>
                    部署日志
                  </Button>
                  <Button size="small" icon={<EditOutlined aria-hidden />} onClick={() => openEdit(r)}>
                    编辑
                  </Button>
                  <Button
                    size="small"
                    danger
                    icon={<DeleteOutlined aria-hidden />}
                    loading={busyId === `nginx-del-${r.id}`}
                    onClick={() => {
                      Modal.confirm({
                        title: `删除代理 ${r.domain}？`,
                        content: '将删除该代理记录（已部署的站点配置需取消部署才会清理）。',
                        okText: '删除',
                        okType: 'danger',
                        cancelText: '取消',
                        onOk: () => runBusy(`nginx-del-${r.id}`, () => xrNginxApi.remove(r.id)),
                      });
                    }}
                  >
                    删除
                  </Button>
                </Space>
              ),
            },
          ]}
        />
      </Card>

      <Card size="small" title="分流预览">
        <Table
          rowKey="id"
          dataSource={proxies}
          pagination={false}
          size="small"
          locale={{ emptyText: '暂无代理：新建一条代理后此处显示域名 → 上游的分流关系。' }}
          columns={[
            { title: '域名', dataIndex: 'domain', key: 'domain' },
            {
              title: '上游',
              key: 'upstream',
              render: (_v, r: XrNginxProxy) => `${r.upstreamAddress}:${r.upstreamPort}`,
            },
            {
              title: 'TLS',
              key: 'tls',
              width: 200,
              render: (_v, r: XrNginxProxy) =>
                !r.enableTls
                  ? '不启用'
                  : certReady(r)
                    ? 'TLS（证书已就绪）'
                    : 'TLS（证书未就绪，链接不可用）',
            },
            { title: '状态', key: 'status', width: 100, render: (_v, r: XrNginxProxy) => statusTag(r.status) },
          ]}
        />
        <Typography.Paragraph type="secondary" style={{ marginTop: 8, marginBottom: 0 }}>
          后端按每条代理生成一个 server 块（location / 全量代理 + Upgrade 透传），WS 与
          XHTTP 走同一上游；面板、订阅、节点分流靠不同域名/上游区分。按路径分流（/panel/、
          /sub/、WS/XHTTP 路径）需后端扩展，本页不虚构该配置。
        </Typography.Paragraph>
      </Card>

      <Modal
        open={formOpen}
        title={editing ? `编辑代理 ${editing.domain}` : '新建 Nginx 代理'}
        destroyOnHidden
        onCancel={() => setFormOpen(false)}
        onOk={() => void onSave()}
        confirmLoading={saving}
        okText="保存"
        cancelText="取消"
      >
        <Form form={form} layout="vertical">
          <Form.Item name="serverId" label="部署到">
            <Select options={serverOptions} />
          </Form.Item>
          <Form.Item name="name" label="名称" rules={[{ required: true, message: '请填写名称' }]}>
            <Input placeholder="例如 面板" />
          </Form.Item>
          <Form.Item name="domain" label="域名" rules={[{ required: true, message: '请填写域名' }]}>
            <Input placeholder="例如 panel.example.com" />
          </Form.Item>
          <Form.Item name="listenPort" label="监听端口" rules={[{ required: true }]}>
            <InputNumber min={1} max={65535} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item name="upstreamAddress" label="上游地址" rules={[{ required: true, message: '请填写上游地址' }]}>
            <Input placeholder="127.0.0.1" />
          </Form.Item>
          <Form.Item name="upstreamPort" label="上游端口" rules={[{ required: true, message: '请填写上游端口' }]}>
            <InputNumber min={1} max={65535} style={{ width: '100%' }} placeholder="面板端口 2053" />
          </Form.Item>
          <Form.Item name="enableTls" label="启用 TLS" valuePropName="checked">
            <Switch />
          </Form.Item>
          <Form.Item noStyle shouldUpdate={(prev, next) => prev.enableTls !== next.enableTls}>
            {({ getFieldValue }) =>
              getFieldValue('enableTls') ? (
                <>
                  <Form.Item
                    name="certPath"
                    label="证书路径"
                    tooltip="面板共享证书路径；留空表示证书未就绪，该代理不可部署"
                  >
                    <Input placeholder="例如 /usr/local/x-ui/cert/cert.crt" />
                  </Form.Item>
                  <Form.Item name="keyPath" label="密钥路径">
                    <Input placeholder="例如 /usr/local/x-ui/cert/private.key" />
                  </Form.Item>
                </>
              ) : null
            }
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        open={logOpen}
        title={logTitle}
        width={720}
        onCancel={() => setLogOpen(false)}
        footer={[
          <Button key="close" type="primary" onClick={() => setLogOpen(false)}>
            关闭
          </Button>,
        ]}
      >
        {logLoading ? (
          '读取中…'
        ) : (
          <pre style={{ maxHeight: 420, overflow: 'auto', whiteSpace: 'pre-wrap', margin: 0 }}>
            {logText}
          </pre>
        )}
      </Modal>
    </XrPanelPageShell>
  );
}
