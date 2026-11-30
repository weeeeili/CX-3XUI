// XRPanel 服务器列表：中转机 / 落地机统一管理。
// 字段：名称、IP、SSH 端口、用户名、已配置 / 未配置、保留端口（可编辑）。
// SSH 密码 / 私钥只在保存时发往后端，列表接口不返回，页面不回显。
import { useCallback, useEffect, useState } from 'react';
import {
  Button,
  Card,
  Form,
  Input,
  InputNumber,
  Modal,
  Select,
  Space,
  Table,
  Tag,
  message,
} from 'antd';
import { DeleteOutlined, EditOutlined, PlusOutlined } from '@ant-design/icons';
import XrPanelPageShell from './XrPanelPageShell';
import {
  formatDateTime,
  parsePortList,
  serverConfigured,
  xrDeployStatusLabel,
  xrEgressesApi,
  xrServersApi,
  type XrEgress,
  type XrServer,
  type XrServerInput,
} from '@/api/xrpanel';

interface ServerFormValues {
  name: string;
  address: string;
  sshPort: number;
  username: string;
  authType: 'password' | 'key';
  password: string;
  privateKey: string;
  reservedPortsText: string;
  remark: string;
}

const EMPTY_FORM: ServerFormValues = {
  name: '',
  address: '',
  sshPort: 22,
  username: 'root',
  authType: 'password',
  password: '',
  privateKey: '',
  reservedPortsText: '3500',
  remark: '',
};

export default function ServersPage() {
  const [messageApi, contextHolder] = message.useMessage();
  const [servers, setServers] = useState<XrServer[]>([]);
  const [loading, setLoading] = useState(true);
  const [backendReady, setBackendReady] = useState<boolean | null>(null);
  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<XrServer | null>(null);
  const [saving, setSaving] = useState(false);
  const [deletingId, setDeletingId] = useState<number | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  // 一键装机的结果弹窗：标题 + 摘要 + 远程完整输出（失败时看它定位到哪一步）。
  const [setupInfo, setSetupInfo] = useState<{ title: string; summary: string; log: string } | null>(null);
  // 集中式 Xray 出口：一台服务器一个出口（gost SOCKS5，监听隧道地址）。
  const [egresses, setEgresses] = useState<XrEgress[]>([]);
  const [egressLog, setEgressLog] = useState<{ title: string; log: string } | null>(null);
  const [egressTest, setEgressTest] = useState<{ id: number; ok: boolean; text: string } | null>(
    null,
  );
  const egressByServerId = new Map(egresses.map((e) => [e.serverId, e]));

  async function runBusy(key: string, fn: () => Promise<{ success?: boolean; msg?: string } | null>) {
    setBusyId(key);
    try {
      const msg = await fn();
      if (msg?.success) {
        messageApi.success(msg?.msg || '操作成功');
        await refresh();
      } else {
        messageApi.error(msg?.msg || '操作失败：后端未就绪或请求失败');
      }
    } finally {
      setBusyId(null);
    }
  }
  async function runSetup(
    key: string,
    row: XrServer,
    label: string,
    fn: (id: number) => Promise<{ success?: boolean; msg?: string; obj?: unknown } | null>,
  ) {
    setBusyId(key);
    try {
      const msg = await fn(row.id);
      const obj = (msg?.obj ?? {}) as Record<string, unknown>;
      const summary =
        obj.xrayVersion || obj.singBoxVersion
          ? `Xray ${String(obj.xrayVersion || '-')} / sing-box ${String(obj.singBoxVersion || '-')}`
          : obj.bbr
            ? `拥塞控制 ${String(obj.bbr)}，队列 ${String(obj.qdisc || '-')}${obj.alreadyEnabled ? '（原本已开启）' : ''}`
            : '';
      if (msg?.success) {
        messageApi.success(`${label}成功${summary ? `：${summary}` : ''}`);
        setSetupInfo({ title: `${row.name} — ${label}`, summary, log: String(obj.log || '') });
        await refresh();
      } else {
        messageApi.error(msg?.msg || `${label}失败`);
        setSetupInfo({ title: `${row.name} — ${label}（失败）`, summary: '', log: String(msg?.msg || '') });
      }
    } finally {
      setBusyId(null);
    }
  }

  const [form] = Form.useForm<ServerFormValues>();

  const refresh = useCallback(async () => {
    setLoading(true);
    const [res, eg] = await Promise.all([xrServersApi.list(), xrEgressesApi.list()]);
    setBackendReady(res.ok);
    setServers(res.items);
    if (eg.ok) setEgresses(eg.items);
    setLoading(false);
  }, []);

  // 初次加载：await 后再 setState（直接调 refresh 会在 effect 内同步 setState，触发 lint）。
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const [res, eg] = await Promise.all([xrServersApi.list(), xrEgressesApi.list()]);
      if (cancelled) return;
      setBackendReady(res.ok);
      setServers(res.items);
      if (eg.ok) setEgresses(eg.items);
      setLoading(false);
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  // 出口测试连接：从面板本机经隧道测到该出口的 SOCKS5，不建记录、不部署。
  async function onTestEgress(row: XrEgress) {
    setBusyId(`egress-test-${row.id}`);
    setEgressTest(null);
    try {
      const msg = await xrEgressesApi.test(row.id);
      if (msg?.success && msg.obj) {
        const r = msg.obj;
        setEgressTest({
          id: row.id,
          ok: true,
          text: `连接通了，延迟 ${r.latencyMs} 毫秒${
            r.handshake ? '，SOCKS5 握手已验证' : '（仅测通 TCP，未验证 SOCKS5 握手）'
          }`,
        });
      } else {
        setEgressTest({ id: row.id, ok: false, text: `连接不通：${msg?.msg || '后端未就绪或请求失败'}` });
      }
    } finally {
      setBusyId(null);
    }
  }

  // 出口部署日志没有独立接口，日志存在行记录的 log 字段里：打开时用 get/:id 取最新行。
  async function openEgressLog(row: XrEgress) {
    const msg = await xrEgressesApi.get(row.id);
    const fresh = (msg?.obj as { log?: string } | null)?.log;
    setEgressLog({
      title: `出口 #${row.id} 部署日志`,
      log: (msg?.success ? fresh || row.log : row.log) || '（无日志）',
    });
  }

  function openAdd() {
    setEditing(null);
    form.setFieldsValue({ ...EMPTY_FORM });
    setFormOpen(true);
  }

  function openEdit(row: XrServer) {
    setEditing(row);
    form.setFieldsValue({
      name: row.name,
      address: row.address,
      sshPort: row.sshPort,
      username: row.username,
      authType: row.authType || 'password',
      // 密码 / 私钥后端不返回，编辑时留空表示不改；填了才更新。
      password: '',
      privateKey: '',
      reservedPortsText: row.reservedPorts || '',
      remark: row.remark || '',
    });
    setFormOpen(true);
  }

  async function onSave() {
    const values = await form.validateFields();
    const input: XrServerInput = {
      name: values.name.trim(),
      address: values.address.trim(),
      sshPort: Number(values.sshPort) || 22,
      username: values.username.trim() || 'root',
      authType: values.authType,
      reservedPorts: values.reservedPortsText || '',
      remark: values.remark.trim(),
    };
    if (values.authType === 'password' && values.password) input.password = values.password;
    if (values.authType === 'key' && values.privateKey) input.privateKey = values.privateKey;
    if (!editing && values.authType === 'password' && !values.password) {
      messageApi.error('新建服务器请填写 SSH 密码（或改用密钥认证并粘贴私钥）。');
      return;
    }
    if (!editing && values.authType === 'key' && !values.privateKey) {
      messageApi.error('新建服务器请粘贴 SSH 私钥（或改用密码认证）。');
      return;
    }
    setSaving(true);
    try {
      const msg = editing
        ? await xrServersApi.update(editing.id, input)
        : await xrServersApi.create(input);
      if (msg?.success) {
        messageApi.success(editing ? '服务器已更新' : '服务器已添加');
        setFormOpen(false);
        await refresh();
      } else {
        messageApi.error(msg?.msg || '保存失败：后端未就绪或请求失败');
      }
    } finally {
      setSaving(false);
    }
  }

  async function onDelete(row: XrServer) {
    setDeletingId(row.id);
    try {
      const msg = await xrServersApi.remove(row.id);
      if (msg?.success) {
        messageApi.success('服务器已删除');
        await refresh();
      } else {
        messageApi.error(msg?.msg || '删除失败：后端未就绪或请求失败');
      }
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <XrPanelPageShell
      title="服务器集中管理"
      description="中转机与落地机统一管理。SSH 登录信息只保存、不回显；保留端口在整机中转时不转发（例如面板端口 3500、SSH 端口、WireGuard 端口）。"
      backendReady={backendReady}
      backendHint="约定接口 GET /panel/api/xrpanel/servers/list 暂未返回数据，待与 XRPanel 后端联调。"
      extraPosition="bottom"
      extra={
        <Button type="primary" icon={<PlusOutlined aria-hidden />} onClick={openAdd}>
          添加服务器
        </Button>
      }
    >
      {contextHolder}
      <Card size="small">
        <Table<XrServer>
          rowKey="id"
          loading={loading}
          dataSource={servers}
          pagination={false}
          locale={{ emptyText: backendReady === false ? '后端未就绪，暂无数据' : '暂无服务器' }}
          columns={[
            { title: '名称', dataIndex: 'name', key: 'name' },
            { title: 'IP / 域名', dataIndex: 'address', key: 'address' },
            { title: 'SSH 端口', dataIndex: 'sshPort', key: 'sshPort', width: 100 },
            { title: '用户名', dataIndex: 'username', key: 'username', width: 110 },
            {
              title: 'SSH 配置',
              key: 'configured',
              width: 110,
              render: (_v, row) =>
                serverConfigured(row) ? (
                  <Tag color="green">已配置</Tag>
                ) : (
                  <Tag color="orange">未配置</Tag>
                ),
            },
            {
              title: '保留端口',
              key: 'reservedPorts',
              render: (_v, row) => {
                const ports = parsePortList(row.reservedPorts || '');
                return ports.length > 0 ? (
                  <Space size={4} wrap>
                    {ports.map((pp) => (
                      <Tag key={pp}>{pp}</Tag>
                    ))}
                  </Space>
                ) : (
                  '-'
                );
              },
            },
            {
              title: '一键装机',
              key: 'setupStatus',
              width: 120,
              render: (_v, row) =>
                row.setupStatus ? (
                  <Tag color={row.setupStatus.endsWith('-failed') ? 'red' : 'green'}>{row.setupStatus}</Tag>
                ) : (
                  '-'
                ),
            },
            {
              title: '出口',
              key: 'egress',
              width: 170,
              render: (_v, row) => {
                const eg = egressByServerId.get(row.id);
                if (!eg) {
                  return (
                    <Space>
                      <Tag>未建</Tag>
                      <Button
                        size="small"
                        loading={busyId === `egress-create-${row.id}`}
                        onClick={() =>
                          void runBusy(`egress-create-${row.id}`, () =>
                            xrEgressesApi.create({ serverId: row.id }),
                          )
                        }
                      >
                        新建出口
                      </Button>
                    </Space>
                  );
                }
                return (
                  <Space>
                    <Tag
                      color={
                        eg.status === 'deployed'
                          ? 'green'
                          : eg.status === 'failed'
                            ? 'red'
                            : 'orange'
                      }
                    >
                      {xrDeployStatusLabel(eg.status)}
                    </Tag>
                    <span>:{eg.socksPort}</span>
                  </Space>
                );
              },
            },
            {
              title: '备注',
              dataIndex: 'remark',
              key: 'remark',
              render: (v: string) => v || '-',
            },
            {
              title: '操作',
              key: 'actions',
              width: 360,
              render: (_v, row) => (
                <Space wrap>
                  <Button
                    size="small"
                    loading={busyId === `test-${row.id}`}
                    onClick={() => void runBusy(`test-${row.id}`, () => xrServersApi.test(row.id))}
                  >
                    测试连接
                  </Button>
                  <Button
                    size="small"
                    disabled={!serverConfigured(row)}
                    loading={busyId === `bbr-${row.id}`}
                    onClick={() => void runSetup(`bbr-${row.id}`, row, '一键开启 BBR+fq', (id) => xrServersApi.enableBBR(id))}
                  >
                    一键开启 BBR+fq
                  </Button>
                  <Button
                    size="small"
                    disabled={!serverConfigured(row)}
                    loading={busyId === `cores-${row.id}`}
                    onClick={() => void runSetup(`cores-${row.id}`, row, '一键安装 Xray+sing-box', (id) => xrServersApi.installCores(id))}
                  >
                    一键安装 Xray+sing-box
                  </Button>
                  <Button size="small" icon={<EditOutlined aria-hidden />} onClick={() => openEdit(row)}>
                    编辑
                  </Button>
                  <Button
                    size="small"
                    danger
                    icon={<DeleteOutlined aria-hidden />}
                    loading={deletingId === row.id}
                    onClick={() => {
                      Modal.confirm({
                        title: `删除服务器 ${row.name}？`,
                        content: '删除后引用它的中转绑定与规则将无法部署。',
                        okText: '删除',
                        okType: 'danger',
                        cancelText: '取消',
                        onOk: () => onDelete(row),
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
        <div style={{ marginTop: 8, color: 'var(--ant-color-text-secondary)' }}>
          共 {servers.length} 台服务器
        </div>
      </Card>

      <Card size="small" title="出口（集中式 Xray）" style={{ marginTop: 16 }}>
        <Table<XrEgress>
          rowKey="id"
          loading={loading}
          dataSource={egresses}
          pagination={false}
          locale={{ emptyText: backendReady === false ? '后端未就绪，暂无数据' : '暂无出口' }}
          columns={[
            {
              title: '服务器',
              key: 'server',
              render: (_v, r) => {
                const s = servers.find((x) => x.id === r.serverId);
                return <span>{s ? `${s.name} (${s.address})` : `#${r.serverId}`}</span>;
              },
            },
            { title: 'SOCKS5 端口', dataIndex: 'socksPort', key: 'socksPort', width: 110 },
            { title: '账号', dataIndex: 'username', key: 'username', width: 120 },
            {
              title: '状态',
              key: 'status',
              width: 100,
              render: (_v, r) => (
                <Tag
                  color={
                    r.status === 'deployed' ? 'green' : r.status === 'failed' ? 'red' : 'orange'
                  }
                >
                  {xrDeployStatusLabel(r.status)}
                </Tag>
              ),
            },
            {
              title: '已部署时间',
              key: 'deployedAt',
              width: 170,
              render: (_v, r) => formatDateTime(r.deployedAt),
            },
            {
              title: '操作',
              key: 'actions',
              width: 380,
              render: (_v, r) => (
                <Space wrap>
                  {r.status === 'deployed' ? (
                    <Button
                      size="small"
                      loading={busyId === `egress-cancel-${r.id}`}
                      onClick={() => void runBusy(`egress-cancel-${r.id}`, () => xrEgressesApi.cancel(r.id))}
                    >
                      取消部署
                    </Button>
                  ) : (
                    <Button
                      size="small"
                      type="primary"
                      loading={busyId === `egress-deploy-${r.id}`}
                      onClick={() => void runBusy(`egress-deploy-${r.id}`, () => xrEgressesApi.deploy(r.id))}
                    >
                      部署
                    </Button>
                  )}
                  <Button
                    size="small"
                    loading={busyId === `egress-test-${r.id}`}
                    onClick={() => void onTestEgress(r)}
                  >
                    测试连接
                  </Button>
                  <Button size="small" onClick={() => void openEgressLog(r)}>
                    部署日志
                  </Button>
                  <Button
                    size="small"
                    danger
                    loading={busyId === `egress-del-${r.id}`}
                    onClick={() => {
                      Modal.confirm({
                        title: `删除出口 #${r.id}？`,
                        content: '将删除该出口记录；已部署的出口需先取消部署，仍有入站用它出站时也不能删（后端会直接报错）。',
                        okText: '删除',
                        okType: 'danger',
                        cancelText: '取消',
                        onOk: () => runBusy(`egress-del-${r.id}`, () => xrEgressesApi.remove(r.id)),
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
        {egressTest && (
          <p style={{ marginTop: 8, marginBottom: 0, color: egressTest.ok ? 'green' : 'red' }}>
            {egressTest.text}
          </p>
        )}
        <p style={{ marginTop: 8, marginBottom: 0, color: 'var(--ant-color-text-secondary)' }}>
          出口是集中式 Xray 的出站口：部署后，本机 Xray 里选了这台服务器的入站经隧道从它出网；部署要求该服务器已有已部署的绑定（隧道），否则后端会直接报错。新建出口用默认值即可（端口 1080、账号 egress，密码由后端随机生成、永不回显）。
        </p>
      </Card>

      <Modal
        open={formOpen}
        title={editing ? `编辑服务器 ${editing.name}` : '添加服务器'}
        destroyOnHidden
        onCancel={() => setFormOpen(false)}
        onOk={onSave}
        confirmLoading={saving}
        okText="保存"
        cancelText="取消"
      >
        <Form form={form} layout="vertical" initialValues={EMPTY_FORM}>
          <Form.Item name="name" label="名称" rules={[{ required: true, message: '请填写名称' }]}>
            <Input placeholder="例如 zoro（中转）/ greencloud（落地）" />
          </Form.Item>
          <Form.Item name="address" label="IP / 域名" rules={[{ required: true, message: '请填写 IP 或域名' }]}>
            <Input placeholder="例如 72.249.207.160" />
          </Form.Item>
          <Form.Item name="sshPort" label="SSH 端口" rules={[{ required: true }]}>
            <InputNumber min={1} max={65535} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item name="username" label="用户名" rules={[{ required: true }]}>
            <Input placeholder="root" />
          </Form.Item>
          <Form.Item name="authType" label="SSH 认证方式">
            <Select
              options={[
                { value: 'password', label: '密码' },
                { value: 'key', label: '私钥' },
              ]}
            />
          </Form.Item>
          <Form.Item noStyle shouldUpdate={(prev, next) => prev.authType !== next.authType}>
            {({ getFieldValue }) =>
              getFieldValue('authType') === 'key' ? (
                <Form.Item
                  name="privateKey"
                  label="SSH 私钥"
                  extra={editing ? '留空表示不改。私钥只保存到后端，永不回显。' : '私钥只保存到后端，永不回显。'}
                >
                  <Input.TextArea rows={4} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" />
                </Form.Item>
              ) : (
                <Form.Item
                  name="password"
                  label="SSH 密码"
                  extra={editing ? '留空表示不改。密码只保存到后端，永不回显。' : '密码只保存到后端，永不回显。'}
                >
                  <Input.Password autoComplete="new-password" />
                </Form.Item>
              )
            }
          </Form.Item>
          <Form.Item
            name="reservedPortsText"
            label="保留端口"
            tooltip="整机中转时不转发这些端口，多个用逗号分隔，例如 3500, 11809, 51820"
          >
            <Input placeholder="3500, 11809, 51820" />
          </Form.Item>
          <Form.Item name="remark" label="备注">
            <Input placeholder="例如 CN2 GIA 洛杉矶" />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        open={egressLog !== null}
        title={egressLog?.title || '出口部署日志'}
        destroyOnHidden
        onCancel={() => setEgressLog(null)}
        footer={[
          <Button key="close" type="primary" onClick={() => setEgressLog(null)}>
            知道了
          </Button>,
        ]}
      >
        <pre style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all', maxHeight: 320, overflow: 'auto' }}>
          {egressLog?.log || '（无日志）'}
        </pre>
      </Modal>

      <Modal
        open={setupInfo !== null}
        title={setupInfo?.title || '一键装机结果'}
        destroyOnHidden
        onCancel={() => setSetupInfo(null)}
        footer={[
          <Button key="close" type="primary" onClick={() => setSetupInfo(null)}>
            知道了
          </Button>,
        ]}
      >
        {setupInfo?.summary ? <p>{setupInfo.summary}</p> : null}
        <pre style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all', maxHeight: 320, overflow: 'auto' }}>
          {setupInfo?.log || '（无输出）'}
        </pre>
      </Modal>
    </XrPanelPageShell>
  );
}
