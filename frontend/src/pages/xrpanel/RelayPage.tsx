// XRPanel 中转：整机绑定（WireGuard 整机中转）+ 单端口规则。
// 方向：用户 → 中转机（入口）→ WireGuard 隧道 → 落地机 → 互联网；
// 回程：互联网 → 落地机 → 中转机 → 用户。单端口规则：中转机监听端口 →
// 落地机 Xray 入站端口，端口不变只换地址（整机模式）或按规则端口转发。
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
import { PlusOutlined, ReloadOutlined } from '@ant-design/icons';
import XrPanelPageShell from './XrPanelPageShell';
import {
  bindingMode,
  bindingModeLabel,
  formatDateTime,
  randomRelayPort,
  xrRelayBindingsApi,
  xrRelayConfigApi,
  xrRelayRulesApi,
  xrServersApi,
  type XrRelayBinding,
  type XrRelayRule,
  type XrServer,
  type XrDeployStatus,
} from '@/api/xrpanel';

function statusTag(status: XrDeployStatus) {
  switch (status) {
    case 'deployed':
      return <Tag color="green">已部署</Tag>;
    case 'failed':
      return <Tag color="red">部署失败</Tag>;
    case 'disabled':
      return <Tag>已禁用</Tag>;
    case 'migrated':
      return <Tag color="blue">已迁移</Tag>;
    default:
      return <Tag color="orange">待部署</Tag>;
  }
}

export default function RelayPage() {
  const [messageApi, contextHolder] = message.useMessage();
  const [servers, setServers] = useState<XrServer[]>([]);
  const [bindings, setBindings] = useState<XrRelayBinding[]>([]);
  const [rules, setRules] = useState<XrRelayRule[]>([]);
  const [loading, setLoading] = useState(true);
  const [backendReady, setBackendReady] = useState<boolean | null>(null);
  const [bindingForm] = Form.useForm();
  const [ruleForm] = Form.useForm();
  const [editingRule, setEditingRule] = useState<XrRelayRule | null>(null);
  const [ruleFormOpen, setRuleFormOpen] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [logOpen, setLogOpen] = useState(false);
  // 订阅自动替换总开关与手动展示地址（后端 /relay-config，单行配置）。
  const [autoReplace, setAutoReplace] = useState(true);
  const [displayOverride, setDisplayOverride] = useState('');
  // 统一展示域名：设置后所有中转节点的订阅地址都用它（例如 zroo.ccwu.cc），
  // 不再混用中转机 IP；手动展示地址（上面）设置时仍优先于它。
  const [panelDomain, setPanelDomain] = useState('');
  const [relayConfigLoaded, setRelayConfigLoaded] = useState(false);
  const [logTitle, setLogTitle] = useState('');
  const [logText, setLogText] = useState('');
  const [logLoading, setLogLoading] = useState(false);

  const serverName = useCallback(
    (id: number) => {
      const s = servers.find((x) => x.id === id);
      return s ? `${s.name} (${s.address})` : `#${id}`;
    },
    [servers],
  );
  const serverOptions = useMemo(
    () => servers.map((s) => ({ value: s.id, label: `${s.name} (${s.address})` })),
    [servers],
  );

  const refresh = useCallback(async () => {
    setLoading(true);
    const [s, b, r] = await Promise.all([
      xrServersApi.list(),
      xrRelayBindingsApi.list(),
      xrRelayRulesApi.list(),
    ]);
    setServers(s.items);
    setBindings(b.items);
    setRules(r.items);
    setBackendReady(s.ok && b.ok && r.ok);
    setLoading(false);
  }, []);

  // 初次加载：await 后再 setState（直接调 refresh 会在 effect 内同步 setState，触发 lint）。
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const [s, b, r, cfg] = await Promise.all([
        xrServersApi.list(),
        xrRelayBindingsApi.list(),
        xrRelayRulesApi.list(),
        xrRelayConfigApi.get(),
      ]);
      if (cancelled) return;
      setServers(s.items);
      setBindings(b.items);
      setRules(r.items);
      if (cfg?.success && cfg.obj) {
        setAutoReplace(cfg.obj.autoReplace);
        setDisplayOverride(cfg.obj.displayAddressOverride || '');
        setPanelDomain(cfg.obj.panelDomain || '');
        setRelayConfigLoaded(true);
      }
      setBackendReady(s.ok && b.ok && r.ok);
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
  async function openLog(
    kind: 'binding' | 'rule',
    row: { id: number; log?: string },
  ) {
    setLogTitle(`${kind === 'binding' ? '整机绑定' : '单端口规则'} #${row.id} 部署日志`);
    setLogOpen(true);
    setLogLoading(true);
    setLogText('');
    try {
      const msg =
        kind === 'binding'
          ? await xrRelayBindingsApi.get(row.id)
          : await xrRelayRulesApi.get(row.id);
      const fresh = (msg?.obj as { log?: string } | null)?.log;
      const text = msg?.success ? fresh || row.log || '' : row.log || '';
      setLogText(text || '（无日志）');
    } finally {
      setLogLoading(false);
    }
  }

  async function saveRelayConfig(next: {
    autoReplace?: boolean;
    displayAddressOverride?: string;
    panelDomain?: string;
  }) {
    const msg = await xrRelayConfigApi.set(next);
    if (msg?.success) {
      if (next.autoReplace !== undefined) setAutoReplace(next.autoReplace);
      if (next.displayAddressOverride !== undefined)
        setDisplayOverride(next.displayAddressOverride);
      if (next.panelDomain !== undefined) setPanelDomain(next.panelDomain);
      messageApi.success('订阅替换配置已保存');
    } else {
      messageApi.error(msg?.msg || '保存失败：后端未就绪或请求失败');
    }
  }

  async function createBinding() {
    const values = await bindingForm.validateFields();
    if (values.relayId === values.landingId) {
      messageApi.error('中转机和落地机不能是同一台服务器。');
      return;
    }
    await runBusy('binding-create', () =>
      xrRelayBindingsApi.create({
        relayId: values.relayId,
        landingId: values.landingId,
      }),
    );
    bindingForm.resetFields();
  }

  // 切换绑定模式：整机中转 <-> 纯隧道。切为纯隧道前必须先把该落地机
  // 的远程入站全部迁移完（迁移入口在入站列表）；切换会去掉 DNAT /
  // MASQUERADE，只留 WireGuard 隧道，失败会停在失败状态并保留日志。
  function switchBindingMode(row: XrRelayBinding) {
    const target = bindingMode(row) === 'whole' ? 'tunnel' : 'whole';
    if (target === 'tunnel') {
      Modal.confirm({
        title: '切换为纯隧道？',
        content:
          '请先把该落地机的远程入站全部迁移完（入站列表 → 迁移到本地）。切换后会去掉 DNAT / MASQUERADE，只保留 WireGuard 隧道，落地机恢复走自己的公网出口；失败会停在失败状态并保留日志。',
        okText: '切换为纯隧道',
        okType: 'danger',
        cancelText: '取消',
        onOk: () =>
          runBusy(`binding-mode-${row.id}`, () => xrRelayBindingsApi.setMode(row.id, 'tunnel')),
      });
      return;
    }
    void runBusy(`binding-mode-${row.id}`, () => xrRelayBindingsApi.setMode(row.id, 'whole'));
  }

  function openRuleForm(rule?: XrRelayRule) {
    setEditingRule(rule || null);
    setRuleFormOpen(true);
    if (rule) {
      ruleForm.setFieldsValue({
        relayId: rule.relayId,
        landingId: rule.landingId,
        listenPort: rule.listenPort,
        targetPort: rule.targetPort,
        protocol: rule.protocol,
        tool: rule.tool,
        enabled: rule.enabled,
      });
    } else {
      ruleForm.setFieldsValue({
        relayId: undefined,
        landingId: undefined,
        listenPort: randomRelayPort(rules.map((r) => r.listenPort)),
        targetPort: undefined,
        protocol: 'tcp+udp',
        tool: 'gost',
        enabled: true,
      });
    }
  }

  async function randomizeListenPort() {
    const relayId = ruleForm.getFieldValue('relayId') as number | undefined;
    if (relayId) {
      // 首选服务端接口：挑该中转机上空闲的监听端口。
      const msg = await xrServersApi.randomPort(relayId);
      const port = (msg?.obj as { port?: number } | null)?.port;
      if (msg?.success && port) {
        ruleForm.setFieldValue('listenPort', port);
        return;
      }
    }
    const used = new Set(rules.map((r) => r.listenPort));
    const current = ruleForm.getFieldValue('listenPort');
    if (typeof current === 'number') used.delete(current);
    ruleForm.setFieldValue('listenPort', randomRelayPort(used));
  }

  async function saveRule() {
    const values = await ruleForm.validateFields();
    if (values.relayId === values.landingId) {
      messageApi.error('中转机和落地机不能是同一台服务器。');
      return;
    }
    const input = {
      relayId: values.relayId,
      landingId: values.landingId,
      listenPort: Number(values.listenPort),
      targetPort: Number(values.targetPort),
      protocol: values.protocol,
      tool: values.tool,
      enabled: !!values.enabled,
    };
    await runBusy(`rule-save-${editingRule?.id ?? 'new'}`, () =>
      editingRule ? xrRelayRulesApi.update(editingRule.id, input) : xrRelayRulesApi.create(input),
    );
    setRuleFormOpen(false);
    setEditingRule(null);
    ruleForm.resetFields();
  }

  return (
    <XrPanelPageShell
      title="隧道一键中转"
      description="整机绑定：用户 → 中转机 → WireGuard 隧道 → 落地机 → 互联网（出口 IP 为落地机）；单端口规则：中转机监听端口 → 落地机 Xray 入站端口。"
      backendReady={backendReady}
      backendHint="约定接口 GET /panel/api/xrpanel/relay-bindings/list、/relay-rules/list 暂未返回数据，待与 XRPanel 后端联调。"
    >
      {contextHolder}
      <Card size="small" title="订阅自动替换" style={{ marginBottom: 16 }}>
        <Space direction="vertical" style={{ width: '100%' }}>
          <Space>
            <Switch
              aria-label="订阅自动替换"
              checked={autoReplace}
              disabled={!relayConfigLoaded}
              onChange={(v) => void saveRelayConfig({ autoReplace: v })}
            />
            <Typography.Text>
              已部署的中转生效后，订阅里的节点地址自动换成中转机地址，端口默认不变；关闭后订阅按原地址下发。
            </Typography.Text>
          </Space>
          <Space>
            <Typography.Text type="secondary">手动展示地址（可选，优先于一切映射）：</Typography.Text>
            <Input
              aria-label="手动展示地址"
              style={{ width: 260 }}
              value={displayOverride}
              disabled={!relayConfigLoaded}
              placeholder="例如 72.249.207.160，留空为不指定"
              onChange={(e) => setDisplayOverride(e.target.value)}
              onBlur={() => void saveRelayConfig({ displayAddressOverride: displayOverride.trim() })}
            />
          </Space>
          <Space>
            <Typography.Text type="secondary">统一展示域名（可选，所有中转节点共用）：</Typography.Text>
            <Input
              aria-label="统一展示域名"
              style={{ width: 260 }}
              value={panelDomain}
              disabled={!relayConfigLoaded}
              placeholder="例如 zroo.ccwu.cc，留空为各用中转机地址"
              onChange={(e) => setPanelDomain(e.target.value)}
              onBlur={() => void saveRelayConfig({ panelDomain: panelDomain.trim() })}
            />
            <Typography.Text type="secondary">
              设置后订阅里所有中转节点的地址都显示为这个域名，端口不变。
            </Typography.Text>
          </Space>
        </Space>
      </Card>
      <Card
        size="small"
        title="整机绑定"
        style={{ marginBottom: 16 }}
        extra={
          <Button icon={<ReloadOutlined aria-hidden />} onClick={() => void refresh()}>
            刷新
          </Button>
        }
      >
        <Form form={bindingForm} layout="inline" style={{ marginBottom: 16, flexWrap: 'wrap', gap: 8 }}>
          <Form.Item
            name="relayId"
            label="中转机"
            rules={[{ required: true, message: '请选择中转机' }]}
          >
            <Select style={{ width: 220 }} placeholder="入口服务器" options={serverOptions} />
          </Form.Item>
          <Form.Item
            name="landingId"
            label="落地机"
            rules={[{ required: true, message: '请选择落地机' }]}
          >
            <Select style={{ width: 220 }} placeholder="出口服务器" options={serverOptions} />
          </Form.Item>
          <Form.Item>
            <Button
              type="primary"
              icon={<PlusOutlined aria-hidden />}
              loading={busyId === 'binding-create'}
              onClick={() => void createBinding()}
            >
              新建绑定
            </Button>
          </Form.Item>
        </Form>
        <Table<XrRelayBinding>
          rowKey="id"
          loading={loading}
          dataSource={bindings}
          pagination={false}
          locale={{ emptyText: backendReady === false ? '后端未就绪，暂无数据' : '暂无绑定' }}
          columns={[
            { title: '中转机', key: 'relay', render: (_v, r) => serverName(r.relayId) },
            { title: '落地机', key: 'landing', render: (_v, r) => serverName(r.landingId) },
            {
              title: '模式',
              key: 'mode',
              width: 100,
              render: (_v, r) => bindingModeLabel(r),
            },
            {
              title: '隧道',
              key: 'tunnel',
              width: 220,
              render: (_v, r) =>
                r.tunnelInterface ? (
                  <span>
                    {r.tunnelSubnet || ''} · {r.tunnelInterface}
                    <br />
                    <Typography.Text type="secondary">
                      {r.tunnelRelayIp || ''} → {r.tunnelLandingIp || ''}
                    </Typography.Text>
                  </span>
                ) : (
                  <Typography.Text type="secondary">—</Typography.Text>
                ),
            },
            { title: '状态', key: 'status', width: 100, render: (_v, r) => statusTag(r.status) },
            {
              title: '已部署时间',
              key: 'deployedAt',
              width: 180,
              render: (_v, r) => formatDateTime(r.deployedAt),
            },
            {
              title: '操作',
              key: 'actions',
              width: 480,
              render: (_v, r) => (
                <Space wrap>
                  <Button
                    size="small"
                    type="primary"
                    loading={busyId === `binding-deploy-${r.id}`}
                    disabled={r.status === 'deployed'}
                    onClick={() => void runBusy(`binding-deploy-${r.id}`, () => xrRelayBindingsApi.deploy(r.id))}
                  >
                    一键部署
                  </Button>
                  <Button
                    size="small"
                    loading={busyId === `binding-refresh-${r.id}`}
                    disabled={r.status !== 'deployed'}
                    title="重新应用当前保留端口/DNAT 规则，无需先取消再部署"
                    onClick={() => void runBusy(`binding-refresh-${r.id}`, () => xrRelayBindingsApi.refresh(r.id))}
                  >
                    更新绑定
                  </Button>
                  <Button
                    size="small"
                    danger
                    loading={busyId === `binding-cancel-${r.id}`}
                    disabled={r.status !== 'deployed'}
                    onClick={() => void runBusy(`binding-cancel-${r.id}`, () => xrRelayBindingsApi.cancel(r.id))}
                  >
                    取消部署
                  </Button>
                  {bindingMode(r) === 'whole' && r.status === 'deployed' ? (
                    <Button
                      size="small"
                      loading={busyId === `binding-mode-${r.id}`}
                      onClick={() => switchBindingMode(r)}
                    >
                      切换为纯隧道
                    </Button>
                  ) : bindingMode(r) === 'tunnel' ? (
                    <Button
                      size="small"
                      loading={busyId === `binding-mode-${r.id}`}
                      onClick={() => switchBindingMode(r)}
                    >
                      切换回整机中转
                    </Button>
                  ) : null}
                  <Button size="small" onClick={() => void openLog('binding', r)}>
                    部署日志
                  </Button>
                  <Button
                    size="small"
                    danger
                    loading={busyId === `binding-del-${r.id}`}
                    onClick={() => void runBusy(`binding-del-${r.id}`, () => xrRelayBindingsApi.remove(r.id))}
                  >
                    删除
                  </Button>
                </Space>
              ),
            },
          ]}
        />
      </Card>

      <Card size="small" title="单端口规则" extra={<Button type="primary" icon={<PlusOutlined aria-hidden />} onClick={() => openRuleForm()}>新建规则</Button>}>
        <Table<XrRelayRule>
          rowKey="id"
          loading={loading}
          dataSource={rules}
          pagination={false}
          locale={{ emptyText: backendReady === false ? '后端未就绪，暂无数据' : '暂无规则' }}
          columns={[
            { title: '中转机', key: 'relay', render: (_v, r) => serverName(r.relayId) },
            { title: '落地机', key: 'landing', render: (_v, r) => serverName(r.landingId) },
            {
              title: '转发',
              key: 'forward',
              render: (_v, r) => (
                <span>
                  <b>{r.listenPort}</b> → {r.targetPort}
                </span>
              ),
            },
            { title: '协议', dataIndex: 'protocol', key: 'protocol', width: 90 },
            { title: '工具', dataIndex: 'tool', key: 'tool', width: 90 },
            {
              title: '启用',
              key: 'enabled',
              width: 70,
              render: (_v, r) => <Tag color={r.enabled ? 'green' : undefined}>{r.enabled ? '启用' : '停用'}</Tag>,
            },
            { title: '状态', key: 'status', width: 100, render: (_v, r) => statusTag(r.status) },
            {
              title: '已部署时间',
              key: 'deployedAt',
              width: 180,
              render: (_v, r) => formatDateTime(r.deployedAt),
            },
            {
              title: '操作',
              key: 'actions',
              width: 320,
              render: (_v, r) => (
                <Space wrap>
                  <Button
                    size="small"
                    type="primary"
                    loading={busyId === `rule-deploy-${r.id}`}
                    disabled={r.status === 'deployed' || !r.enabled}
                    onClick={() => void runBusy(`rule-deploy-${r.id}`, () => xrRelayRulesApi.deploy(r.id))}
                  >
                    一键部署
                  </Button>
                  <Button
                    size="small"
                    danger
                    loading={busyId === `rule-cancel-${r.id}`}
                    disabled={r.status !== 'deployed'}
                    onClick={() => void runBusy(`rule-cancel-${r.id}`, () => xrRelayRulesApi.cancel(r.id))}
                  >
                    取消部署
                  </Button>
                  <Button size="small" onClick={() => void openLog('rule', r)}>
                    部署日志
                  </Button>
                  <Button size="small" onClick={() => openRuleForm(r)}>
                    编辑
                  </Button>
                  <Button
                    size="small"
                    danger
                    loading={busyId === `rule-del-${r.id}`}
                    onClick={() => void runBusy(`rule-del-${r.id}`, () => xrRelayRulesApi.remove(r.id))}
                  >
                    删除
                  </Button>
                </Space>
              ),
            },
          ]}
        />
        <Typography.Paragraph type="secondary" style={{ marginTop: 8, marginBottom: 0 }}>
          提示：已停用的规则需先启用再部署；改动端口或工具后状态回到待部署，需重新一键部署。
        </Typography.Paragraph>
      </Card>

      <Modal
        open={ruleFormOpen}
        title={editingRule ? `编辑规则 #${editingRule.id}` : '新建单端口规则'}
        destroyOnHidden
        onCancel={() => {
          setRuleFormOpen(false);
          setEditingRule(null);
          ruleForm.resetFields();
        }}
        onOk={() => void saveRule()}
        confirmLoading={busyId?.startsWith('rule-save-')}
        okText="保存"
        cancelText="取消"
      >
        <Form form={ruleForm} layout="vertical">
          <Form.Item name="relayId" label="中转机" rules={[{ required: true, message: '请选择中转机' }]}>
            <Select placeholder="入口服务器" options={serverOptions} />
          </Form.Item>
          <Form.Item name="landingId" label="落地机" rules={[{ required: true, message: '请选择落地机' }]}>
            <Select placeholder="出口服务器" options={serverOptions} />
          </Form.Item>
          <Form.Item label="中转机监听端口" htmlFor="relay-listen-port" required>
            <Space.Compact style={{ display: 'flex' }}>
              <Form.Item name="listenPort" noStyle rules={[{ required: true, message: '请填写监听端口' }]}>
                <InputNumber id="relay-listen-port" min={1} max={65535} style={{ flex: 1 }} />
              </Form.Item>
              <Button onClick={() => void randomizeListenPort()}>换一个随机端口</Button>
            </Space.Compact>
            <Typography.Text type="secondary">
              优先由服务端挑空闲端口（需先选定中转机），后端不可用时本地随机 20000–39999 并避开已有规则端口。
            </Typography.Text>
          </Form.Item>
          <Form.Item name="targetPort" label="落地机目标端口（Xray 入站端口）" rules={[{ required: true, message: '请填写目标端口' }]}>
            <InputNumber min={1} max={65535} style={{ width: '100%' }} placeholder="例如 59596" />
          </Form.Item>
          <Form.Item name="protocol" label="协议" rules={[{ required: true }]}>
            <Select
              options={[
                { value: 'tcp+udp', label: 'TCP + UDP' },
                { value: 'tcp', label: 'TCP' },
                { value: 'udp', label: 'UDP' },
              ]}
            />
          </Form.Item>
          <Form.Item name="tool" label="转发工具" rules={[{ required: true }]}>
            <Select
              options={[
                { value: 'gost', label: 'gost' },
                { value: 'realm', label: 'realm' },
                { value: 'socat', label: 'socat' },
                { value: 'iptables', label: 'iptables' },
              ]}
            />
          </Form.Item>
          <Form.Item name="enabled" label="启用" valuePropName="checked">
            <Switch />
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
