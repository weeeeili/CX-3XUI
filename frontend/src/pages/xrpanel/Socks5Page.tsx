// SOCKS 一键中转（Xray 路由方式）：不启动任何监听。部署时在面板本机
// Xray 配置里加一个 socks 出站（指向落地 IP 上的 SOCKS5）加一条路由
// 规则（所选客户端 + 所选入站 → 该出站），再重启 Xray；所选客户端经
// 所选入站的流量就从落地 IP 出口。手机继续导原来的 VMess/VLESS 节点，
// 不用加 SOCKS5 节点、不用改任何东西。落地机上的 SOCKS5 由用户自己保证
// 在跑，面板永远不登落地机、不在上面部署任何东西。
// 列表显示路由关系：客户端 → 入站 → 落地出口 IP:端口。
// 部署时关联一个客户端与一个入站节点：部署后所选客户端经所选入站节点、由落地机出口。
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Button,
  Card,
  Col,
  Form,
  Input,
  InputNumber,
  Modal,
  Row,
  Select,
  Space,
  Table,
  Tag,
  Typography,
  message,
} from 'antd';
import XrPanelPageShell from './XrPanelPageShell';
import { HttpUtil } from '@/utils';
import { useInboundOptions } from '@/api/queries/useInboundOptions';
import type { InboundOption } from '@/schemas/client';
import {
  formatDateTime,
  xrServersApi,
  xrSocks5Api,
  type XrServer,
  type XrSocks5Relay,
  type XrSocks5Status,
} from '@/api/xrpanel';

// 后端状态与绑定/规则共用 pending / deployed / failed / disabled。
function statusTag(status: XrSocks5Status) {
  switch (status) {
    case 'deployed':
      return <Tag color="green">运行中</Tag>;
    case 'failed':
      return <Tag color="red">启动失败</Tag>;
    case 'disabled':
      return <Tag>已停用</Tag>;
    default:
      return <Tag color="orange">待部署</Tag>;
  }
}

const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6_RE =
  /^(([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|::([0-9a-fA-F]{1,4}:)*[0-9a-fA-F]{1,4}|::)$/;

function isValidIp(value: string): boolean {
  return IPV4_RE.test(value) || IPV6_RE.test(value);
}

export interface ClientChoice {
  id: number;
  email: string;
}

// useClientOptions 只返回邮箱字符串（丢掉了记录 id），这里直接调
// GET /panel/api/clients/list 并做容错解析：任一环节失败都返回空列表 +
// failed 标志，页面不崩、选择器照常渲染。
async function fetchClientChoices(): Promise<{ items: ClientChoice[]; failed: boolean }> {
  try {
    const msg = await HttpUtil.get('/panel/api/clients/list', undefined, { silent: true });
    if (!msg?.success) return { items: [], failed: true };
    const obj = msg.obj as unknown;
    const raw: unknown[] = Array.isArray(obj)
      ? obj
      : Array.isArray((obj as { list?: unknown } | null)?.list)
        ? (obj as { list: unknown[] }).list
        : Array.isArray((obj as { clients?: unknown } | null)?.clients)
          ? (obj as { clients: unknown[] }).clients
          : [];
    const items: ClientChoice[] = [];
    for (const entry of raw) {
      const row = entry as { id?: unknown; email?: unknown } | null;
      const id = typeof row?.id === 'number' ? row.id : Number(row?.id);
      const email = typeof row?.email === 'string' ? row.email.trim() : '';
      if (Number.isInteger(id) && id > 0 && email) items.push({ id, email });
    }
    return { items, failed: false };
  } catch {
    return { items: [], failed: true };
  }
}

function inboundLabel(inbound: InboundOption): string {
  const name = inbound.remark?.trim() || inbound.tag?.trim() || `#${inbound.id}`;
  return inbound.port ? `${name} :${inbound.port}` : name;
}

export default function Socks5Page() {
  const [messageApi, contextHolder] = message.useMessage();
  const [servers, setServers] = useState<XrServer[]>([]);
  const [relays, setRelays] = useState<XrSocks5Relay[]>([]);
  const [clients, setClients] = useState<ClientChoice[]>([]);
  const [clientsFailed, setClientsFailed] = useState(false);
  const [loading, setLoading] = useState(true);
  const [backendReady, setBackendReady] = useState<boolean | null>(null);
  const [form] = Form.useForm();
  const [deploying, setDeploying] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{ ok: boolean; text: string } | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  // 入站选项走 useInboundOptions（GET /panel/api/inbounds/options，返回
  // InboundOption[]：id / remark / tag / port）；加载失败时 data 为空、
  // isError 为真，页面同样不崩。
  const { data: inboundOptions = [], isError: inboundsFailed } = useInboundOptions();

  const serverById = useMemo(() => {
    const map = new Map<number, XrServer>();
    for (const s of servers) map.set(s.id, s);
    return map;
  }, [servers]);
  const serverOptions = useMemo(
    () => servers.map((s) => ({ value: s.id, label: `${s.name} (${s.address})` })),
    [servers],
  );
  const clientById = useMemo(() => {
    const map = new Map<number, ClientChoice>();
    for (const c of clients) map.set(c.id, c);
    return map;
  }, [clients]);
  const clientOptions = useMemo(
    () => clients.map((c) => ({ value: c.id, label: c.email })),
    [clients],
  );
  const inboundById = useMemo(() => {
    const map = new Map<number, InboundOption>();
    for (const inbound of inboundOptions) map.set(inbound.id, inbound);
    return map;
  }, [inboundOptions]);
  const inboundSelectOptions = useMemo(
    () => inboundOptions.map((inbound) => ({ value: inbound.id, label: inboundLabel(inbound) })),
    [inboundOptions],
  );

  const refresh = useCallback(async () => {
    setLoading(true);
    const [s, r, c] = await Promise.all([
      xrServersApi.list(),
      xrSocks5Api.list(),
      fetchClientChoices(),
    ]);
    setServers(s.items);
    setRelays(r.items);
    setClients(c.items);
    setClientsFailed(c.failed);
    setBackendReady(s.ok && r.ok);
    setLoading(false);
  }, []);

  // 初次加载：await 后再 setState（直接调 refresh 会在 effect 内同步 setState，触发 lint）。
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const [s, r, c] = await Promise.all([
        xrServersApi.list(),
        xrSocks5Api.list(),
        fetchClientChoices(),
      ]);
      if (cancelled) return;
      setServers(s.items);
      setRelays(r.items);
      setClients(c.items);
      setClientsFailed(c.failed);
      setBackendReady(s.ok && r.ok);
      setLoading(false);
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  async function onDeploy() {
    const values = await form.validateFields();
    setDeploying(true);
    try {
      const msg = await xrSocks5Api.create({
        relayId: values.relayId,
        clientId: values.clientId,
        inboundId: values.inboundId,
        socksIp: typeof values.socksIp === 'string' ? values.socksIp.trim() : '',
        socksPort: Number(values.port),
        username: values.username.trim(),
        password: values.password,
      });
      if (msg?.success) {
        messageApi.success('SOCKS5 中转已部署');
        form.resetFields();
        await refresh();
      } else {
        messageApi.error(msg?.msg || '部署失败：后端未就绪或请求失败');
      }
    } finally {
      setDeploying(false);
    }
  }

  // 测试连接：只测所选中转机到所填落地 IP:端口的连通性，不建记录、
  // 不部署。客户端/入站还没选也能点，只校验中转机、落地 IP、端口、账号密码。
  async function onTest() {
    const values = await form.validateFields(['relayId', 'socksIp', 'port', 'username', 'password']);
    setTesting(true);
    setTestResult(null);
    try {
      const msg = await xrSocks5Api.test({
        relayId: values.relayId,
        clientId: typeof values.clientId === 'number' ? values.clientId : 0,
        inboundId: typeof values.inboundId === 'number' ? values.inboundId : 0,
        socksIp: (values.socksIp as string).trim(),
        socksPort: Number(values.port),
        username: (values.username as string).trim(),
        password: values.password as string,
      });
      if (msg?.success && msg.obj) {
        const r = msg.obj;
        setTestResult({
          ok: true,
          text: `连接通了，延迟 ${r.latencyMs} 毫秒${
            r.handshake ? '，SOCKS5 握手已验证' : '（仅测通 TCP，未验证 SOCKS5 握手）'
          }`,
        });
      } else {
        setTestResult({ ok: false, text: `连接不通：${msg?.msg || '后端未就绪或请求失败'}` });
      }
    } finally {
      setTesting(false);
    }
  }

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

  return (
    <XrPanelPageShell
      title="SOCKS 一键中转"
      description="部署后，所选客户端经所选入站的流量从落地 SOCKS5 出口；手机继续用原来的 VMess/VLESS 节点，不用改。落地机上的 SOCKS5 需自行保证在跑，面板不登落地机；列表显示路由关系，不是用来连的地址。"
      backendReady={backendReady}
      backendHint="约定接口 GET /panel/api/xrpanel/socks5-relays/list 暂未返回数据，待与 XRPanel 后端联调。"
    >
      {contextHolder}
      <Card size="small" title="新建 SOCKS5 中转" style={{ marginBottom: 16 }}>
        <Form form={form} layout="vertical">
          {/* 第一行：中转机 / 客户端 / 入站节点 */}
          <Row gutter={12}>
            <Col xs={24} md={8}>
              <Form.Item name="relayId" label="中转机" rules={[{ required: true, message: '请选择中转机' }]}>
                <Select placeholder="SOCKS5 所在服务器" options={serverOptions} />
              </Form.Item>
            </Col>
            <Col xs={24} md={8}>
              <Form.Item name="clientId" label="客户端" rules={[{ required: true, message: '请选择客户端' }]}>
                <Select
                  showSearch
                  optionFilterProp="label"
                  placeholder="按邮箱选择客户端"
                  options={clientOptions}
                  notFoundContent={clientsFailed ? '客户端列表加载失败' : '暂无客户端'}
                />
              </Form.Item>
            </Col>
            <Col xs={24} md={8}>
              <Form.Item name="inboundId" label="入站节点" rules={[{ required: true, message: '请选择入站节点' }]}>
                <Select
                  showSearch
                  optionFilterProp="label"
                  placeholder="选择入站节点"
                  options={inboundSelectOptions}
                  notFoundContent={inboundsFailed ? '入站列表加载失败' : '暂无入站节点'}
                />
              </Form.Item>
            </Col>
          </Row>
          {/* 第二行：SOCKS5 IP + 账号（SOCKS5 IP 必填，手动填写；出口 IP 就是这里填的 IP） */}
          <Row gutter={12}>
            <Col xs={24} md={12}>
              <Form.Item
                name="socksIp"
                label="SOCKS5 IP"
                extra="出口 IP 就是这里填的 IP，手动填写；落地机上的 SOCKS5 需你自己保证在跑，部署前会从中转机探测该 IP:端口是否通，不通就不部署。"
                rules={[
                  {
                    validator: (_rule, value: string | undefined) => {
                      const v = (value || '').trim();
                      if (!v) return Promise.reject(new Error('请填写 SOCKS5 IP'));
                      return isValidIp(v)
                        ? Promise.resolve()
                        : Promise.reject(new Error('请填写合法的 IPv4 或 IPv6 地址'));
                    },
                  },
                ]}
              >
                <Input placeholder="手动填写落地机 IP，如 96.9.228.8" />
              </Form.Item>
            </Col>
            <Col xs={24} md={12}>
              <Form.Item name="username" label="账号" rules={[{ required: true, message: '请填写账号' }]}>
                <Input placeholder="账号" />
              </Form.Item>
            </Col>
          </Row>
          {/* 第三行：密码 + 端口 */}
          <Row gutter={12}>
            <Col xs={24} md={12}>
              <Form.Item name="password" label="密码" rules={[{ required: true, message: '请填写密码' }]}>
                <Input.Password placeholder="密码" autoComplete="new-password" />
              </Form.Item>
            </Col>
            <Col xs={24} md={12}>
              <Form.Item name="port" label="端口" rules={[{ required: true, message: '请填写端口' }]}>
                <InputNumber min={1} max={65535} placeholder="1080" style={{ width: '100%' }} />
              </Form.Item>
            </Col>
          </Row>
          {(clientsFailed || inboundsFailed) && (
            <Typography.Paragraph type="warning" style={{ marginBottom: 8 }}>
              {clientsFailed && inboundsFailed
                ? '客户端与入站列表加载失败，请稍后刷新重试。'
                : clientsFailed
                  ? '客户端列表加载失败，请稍后刷新重试。'
                  : '入站列表加载失败，请稍后刷新重试。'}
            </Typography.Paragraph>
          )}
          <Row justify="end">
            <Col>
              <Form.Item style={{ marginBottom: 0 }}>
                <Button type="primary" loading={deploying} onClick={() => void onDeploy()}>
                  一键部署
                </Button>
              </Form.Item>
            </Col>
          </Row>
          <Row justify="end" style={{ marginTop: 8 }}>
            <Col>
              <Button loading={testing} onClick={() => void onTest()}>
                测试连接
              </Button>
            </Col>
          </Row>
          {testResult && (
            <Typography.Paragraph
              type={testResult.ok ? 'success' : 'danger'}
              style={{ marginTop: 8, marginBottom: 0, textAlign: 'right' }}
            >
              {testResult.text}
            </Typography.Paragraph>
          )}
        </Form>
      </Card>

      <Card size="small" title="SOCKS5 中转列表">
        <Table<XrSocks5Relay>
          rowKey="id"
          loading={loading}
          dataSource={relays}
          pagination={false}
          locale={{ emptyText: backendReady === false ? '后端未就绪，暂无数据' : '暂无 SOCKS5 中转' }}
          columns={[
            {
              title: '中转机',
              key: 'chain',
              render: (_v, r) => {
                const a = serverById.get(r.relayId);
                return <span>{a ? `${a.name} (${a.address})` : `#${r.relayId}`}</span>;
              },
            },
            {
              title: '客户端',
              key: 'client',
              render: (_v, r) => {
                if (!r.clientId) return '-';
                return clientById.get(r.clientId)?.email ?? `#${r.clientId}`;
              },
            },
            {
              title: '入站节点',
              key: 'inbound',
              render: (_v, r) => {
                if (!r.inboundId) return '-';
                const inbound = inboundById.get(r.inboundId);
                return inbound ? inboundLabel(inbound) : `#${r.inboundId}`;
              },
            },
            { title: 'SOCKS5 端口', dataIndex: 'socksPort', key: 'socksPort', width: 110 },
            { title: '账号', dataIndex: 'username', key: 'username', width: 120 },
            { title: '状态', key: 'status', width: 100, render: (_v, r) => statusTag(r.status) },
            {
              title: '路由关系',
              key: 'route',
              render: (_v, r) => {
                // 路由关系，不是用来连的地址：所选客户端经所选入站的
                // 流量从落地 SOCKS5 出口；手机继续用原来的节点。
                // 密码后端永不回显，这里不显示密码。
                const client = r.clientId
                  ? clientById.get(r.clientId)?.email ?? `#${r.clientId}`
                  : '-';
                const inbound = r.inboundId ? inboundById.get(r.inboundId) : undefined;
                const inboundName = inbound ? inboundLabel(inbound) : `#${r.inboundId ?? '-'}`;
                const exit = `${(r.socksIp || '').trim() || '-'}:${r.socksPort}`;
                return <Typography.Text>{`${client} → ${inboundName} → ${exit}`}</Typography.Text>;
              },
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
              width: 220,
              render: (_v, r) => (
                <Space>
                  {r.status === 'deployed' ? (
                    <Button
                      size="small"
                      loading={busyId === `socks5-stop-${r.id}`}
                      onClick={() => void runBusy(`socks5-stop-${r.id}`, () => xrSocks5Api.cancel(r.id))}
                    >
                      停止
                    </Button>
                  ) : (
                    <Button
                      size="small"
                      type="primary"
                      loading={busyId === `socks5-start-${r.id}`}
                      onClick={() => void runBusy(`socks5-start-${r.id}`, () => xrSocks5Api.deploy(r.id))}
                    >
                      启动
                    </Button>
                  )}
                  <Button
                    size="small"
                    danger
                    loading={busyId === `socks5-del-${r.id}`}
                    onClick={() => {
                      Modal.confirm({
                        title: `删除 SOCKS5 中转 #${r.id}？`,
                        content: '将删除该客户端的出站与路由规则并重启 Xray，同时删除该记录；落地机不动。',
                        okText: '删除',
                        okType: 'danger',
                        cancelText: '取消',
                        onOk: () => runBusy(`socks5-del-${r.id}`, () => xrSocks5Api.remove(r.id)),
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
        <Typography.Paragraph type="secondary" style={{ marginTop: 8, marginBottom: 0 }}>
          部署后，所选客户端经所选入站的流量从落地 SOCKS5 出口；手机继续用原来的 VMess/VLESS 节点，不用改。密码由后端加密保存、永不回显，部署时填写的密码请自行保管。
        </Typography.Paragraph>
      </Card>
    </XrPanelPageShell>
  );
}
