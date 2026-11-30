import { NativeSelect } from '@/components/form/NativeSelect';
import { useEffect, useMemo, useRef, useState, useId } from 'react';
import type { KeyboardEvent } from 'react';
import { useTranslation } from 'react-i18next';

import dayjs from 'dayjs';
import {
  Alert,
  ConfigProvider,
  Form,
  Input,
  InputNumber,
  Modal,
  Radio,
  Select,
  Switch,
  Tabs,
  message,
} from 'antd';
import { Controller, FormProvider, useForm, useWatch } from 'react-hook-form';

import { HttpUtil, NumberFormatter, RandomUtil, SizeFormatter, Wireguard } from '@/utils';
import type { RealityScanResult, RealityWatchEntry } from '@/generated/types';
import {
  rawInboundToFormValues,
  formValuesToWirePayload,
  withoutClients,
} from '@/lib/xray/inbound-form-adapter';
import { createDefaultInboundSettings } from '@/lib/xray/inbound-defaults';
import { generateAwgObfuscation } from '@/lib/xray/amneziawg-obfuscation';
import { composeInboundTag, isAutoInboundTag, type InboundTagInput } from '@/lib/xray/inbound-tag';
import { findPreset, PROTOCOL_PRESETS } from '@/lib/xray/protocol-presets';
import {
  canEnableReality,
  canEnableSniffing,
  canEnableStream,
  canEnableTls,
  isSS2022,
} from '@/lib/xray/protocol-capabilities';
import {
  InboundDbFieldsSchema,
  InboundFormBaseSchema,
  InboundFormSchema,
  type InboundFormValues,
} from '@/schemas/forms/inbound-form';
import { FormField, rhfZodValidate } from '@/components/form/rhf';
import { Protocols, TRAFFIC_RESETS } from '@/schemas/primitives';
import { SockoptStreamSettingsSchema } from '@/schemas/protocols/stream/sockopt';
import { HysteriaStreamSettingsSchema } from '@/schemas/protocols/stream/hysteria';
import {
  createHysteriaTlsSettingsWithDefaultCert,
  createMasqueTlsSettingsWithDefaultCert,
} from '@/lib/xray/inbound-tls-defaults';
import { MASQUE_DEFAULT_PATH } from '@/schemas/protocols/stream/masque';
import { NODE_ELIGIBLE_PROTOCOLS } from '@/lib/xray/node-protocols';
import { VLESS_AUTH_LABEL_KEYS, vlessEncryptionAuthKind } from '@/lib/xray/vless-encryption';
import { SniffingSchema } from '@/schemas/primitives/sniffing';
import { TcpStreamSettingsSchema } from '@/schemas/protocols/stream/tcp';
import { KcpStreamSettingsSchema } from '@/schemas/protocols/stream/kcp';
import { WsStreamSettingsSchema } from '@/schemas/protocols/stream/ws';
import { GrpcStreamSettingsSchema } from '@/schemas/protocols/stream/grpc';
import { HttpUpgradeStreamSettingsSchema } from '@/schemas/protocols/stream/httpupgrade';
import { XHttpStreamSettingsSchema } from '@/schemas/protocols/stream/xhttp';
import { XDriveStreamSettingsSchema } from '@/schemas/protocols/stream/xdrive';
import { DateTimePicker } from '@/components/form';
import { FinalMaskField } from '@/lib/xray/forms/fields';
import XDriveForm from '@/lib/xray/forms/transport/XDriveForm';
import './InboundFormModal.css';

import { AdvancedAllEditor, AdvancedSliceEditor } from './advanced-editors';
import { formatInboundIssue, formatInboundValidation } from './formatValidationError';
import {
  AmneziawgFields,
  HttpFields,
  HysteriaFields,
  MasqueSettingsFields,
  MasqueStreamFields,
  MixedFields,
  MtprotoFields,
  ShadowsocksFields,
  TuicFields,
  TunFields,
  TunnelFields,
  VlessFields,
  WireguardFields,
} from './protocols';
import {
  GrpcForm,
  HttpUpgradeForm,
  KcpForm,
  RawForm,
  SockoptForm,
  WsForm,
  XhttpForm,
} from './transport';
import { RealityForm, TlsForm } from './security';
import { useSecurityActions } from './useSecurityActions';
import { useInboundFallbacks } from './useInboundFallbacks';
import FallbacksCard from './FallbacksCard';
import SniffingTab from './SniffingTab';

import type { DBInbound } from '@/models/dbinbound';
import type { NodeRecord } from '@/api/queries/useNodesQuery';
import { buildXrInboundWirePayload } from '@/lib/xray/inbound-egress-payload';
import {
  randomRelayPort,
  xrEgressesApi,
  xrRemoteInboundsApi,
  xrServersApi,
  type XrDeployStatus,
  type XrEgress,
  type XrServer,
} from '@/api/xrpanel';

const PROTOCOL_OPTIONS = Object.values(Protocols).map((p) => ({ value: p, label: p }));
const SHARE_ADDR_STRATEGIES = ['node', 'listen', 'custom'] as const;
const SHARE_ADDR_HOSTNAME_RE =
  /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$/;

function inboundPopupContainer(trigger?: HTMLElement): HTMLElement {
  return (
    trigger?.closest<HTMLElement>('.ant-modal-body') ?? trigger?.parentElement ?? document.body
  );
}

function loopInboundFocus(event: KeyboardEvent<HTMLDivElement>) {
  if (event.key !== 'Tab') return;
  const first = event.currentTarget.querySelector<HTMLButtonElement>(
    '.ant-modal-close:not(:disabled)',
  );
  const last = Array.from(
    event.currentTarget.querySelectorAll<HTMLButtonElement>(
      '.ant-modal-footer button:not(:disabled)',
    ),
  ).at(-1);
  if (first && last && event.target === (event.shiftKey ? first : last)) {
    event.preventDefault();
    (event.shiftKey ? last : first).focus();
  }
}

// XRPanel：证书是否就绪。默认播种的证书是空占位（certificateFile: ''），
// 只有填了证书文件路径或证书内容才算就绪；Reality 则要求私钥与目标站都已填。
// 未就绪时 TLS / Hysteria2 的分享链接不可用，表单顶部红色提示（不改原有证书逻辑）。
function tlsCertReady(tlsSettings: unknown): boolean {
  const tls = tlsSettings as
    | { certificates?: { certificateFile?: string; certificate?: unknown[] }[] }
    | undefined;
  const certs = tls?.certificates;
  if (!Array.isArray(certs)) return false;
  return certs.some(
    (c) =>
      (typeof c.certificateFile === 'string' && c.certificateFile.trim() !== '') ||
      (Array.isArray(c.certificate) && c.certificate.length > 0),
  );
}

function realityReady(realitySettings: unknown): boolean {
  const r = realitySettings as { privateKey?: string; target?: string } | undefined;
  return (
    typeof r?.privateKey === 'string' &&
    r.privateKey.trim() !== '' &&
    typeof r?.target === 'string' &&
    r.target.trim() !== ''
  );
}

function isValidShareAddrInput(value: string): boolean {
  const v = value.trim();
  if (v.length === 0) return true;
  if (v.includes('://') || v.startsWith('//') || /[/?#@]/.test(v)) return false;
  if (v.startsWith('[')) {
    if (!v.endsWith(']')) return false;
    try {
      new URL(`http://${v}`);
      return true;
    } catch {
      return false;
    }
  }
  if (v.includes(':')) {
    try {
      new URL(`http://[${v}]`);
      return true;
    } catch {
      return false;
    }
  }
  return SHARE_ADDR_HOSTNAME_RE.test(v);
}

interface RhfValidationIssue {
  path: PropertyKey[];
  message: string;
}

function firstRhfValidationIssue(
  value: unknown,
  path: PropertyKey[] = [],
): RhfValidationIssue | null {
  if (!value || typeof value !== 'object') return null;
  const record = value as Record<string, unknown>;
  // `type` is what marks a react-hook-form leaf FieldError; anything else is a group.
  if ('type' in record) {
    return { path, message: typeof record.message === 'string' ? record.message : '' };
  }
  for (const key of Object.keys(record)) {
    const issue = firstRhfValidationIssue(record[key], [...path, key]);
    if (issue) return issue;
  }
  return null;
}

function tabForValidationPath(path: PropertyKey[]): string {
  if (path[0] === 'settings') return 'protocol';
  if (path[0] === 'sniffing') return 'sniffing';
  if (path[0] === 'streamSettings') {
    if (path[1] === 'security' || path[1] === 'realitySettings' || path[1] === 'tlsSettings')
      return 'security';
    return 'stream';
  }
  return 'basic';
}

interface InboundFormModalProps {
  open: boolean;
  onClose: () => void;
  onSaved: () => void;
  mode: 'add' | 'edit';
  dbInbound: DBInbound | null;
  dbInbounds: DBInbound[];
  availableNodes?: NodeRecord[];
  availableNodesFetched?: boolean;
}

function buildAddModeValues(): InboundFormValues {
  const settings = createDefaultInboundSettings('vless') ?? undefined;
  return rawInboundToFormValues({
    protocol: 'vless',
    settings,
    streamSettings: {
      network: 'tcp',
      security: 'none',
      tcpSettings: TcpStreamSettingsSchema.parse({ header: { type: 'none' } }),
    },
    sniffing: SniffingSchema.parse({}),
    port: RandomUtil.randomInteger(10000, 60000),
    listen: '',
    tag: '',
    enable: true,
    trafficReset: 'never',
  });
}

/*
 * Switching `network` swaps which per-network key (tcpSettings, wsSettings,
 * grpcSettings, ...) appears on the wire. Seed each network's blob with its
 * Zod schema defaults so every field inside the network sub-form has a
 * defined starting value (KCP needs MTU=1350 etc., XHTTP needs the ""
 * sentinels so the "Default" option shows instead of blank).
 */
function newStreamSlice(n: string): Record<string, unknown> {
  switch (n) {
    case 'tcp':
      return TcpStreamSettingsSchema.parse({ header: { type: 'none' } });
    case 'kcp':
      return KcpStreamSettingsSchema.parse({});
    case 'ws':
      return WsStreamSettingsSchema.parse({});
    case 'grpc':
      return GrpcStreamSettingsSchema.parse({});
    case 'httpupgrade':
      return HttpUpgradeStreamSettingsSchema.parse({});
    case 'xhttp':
      return XHttpStreamSettingsSchema.parse({});
    case 'xdrive':
      return XDriveStreamSettingsSchema.parse({});
    default:
      return {};
  }
}

export default function InboundFormModal({
  open,
  onClose,
  onSaved,
  mode,
  dbInbound,
  dbInbounds,
  availableNodes,
  availableNodesFetched = true,
}: InboundFormModalProps) {
  const { t } = useTranslation();
  const uid = useId();
  const [messageApi, messageContextHolder] = message.useMessage();
  const [modal, modalContextHolder] = Modal.useModal();
  const methods = useForm<InboundFormValues>({ defaultValues: buildAddModeValues() });
  const setV = methods.setValue as unknown as (name: string, value: unknown) => void;
  const getV = methods.getValues as unknown as (name?: string) => unknown;
  const control = methods.control;
  const [saving, setSaving] = useState(false);
  const [presetId, setPresetId] = useState('');
  // XRPanel 部署到的服务器：0 = 面板本机（原有本地流程），>0 = XRPanel
  // 服务器表里的服务器，保存后经 SSH 下发为该服务器上的独立核心。
  // 仅新建时可用，编辑时入站已定，不可迁移。
  const [xrTargetServerId, setXrTargetServerId] = useState(0);
  const [xrServers, setXrServers] = useState<XrServer[]>([]);
  // 集中式 Xray 出口：只在入站跑本地时可选。编辑时先查远程行：
  // 有远程行且 status 为 deployed/pending/failed = 仍跑远程，不显示；
  // 无行（本地）或 migrated（已迁回本机）才显示。
  // 'none' = 无远程行（本地）；null = 编辑时远程行还没查到。
  const [xrEgressServerId, setXrEgressServerId] = useState(0);
  const [xrEgresses, setXrEgresses] = useState<XrEgress[]>([]);
  const [editRemoteStatus, setEditRemoteStatus] = useState<XrDeployStatus | 'none' | null>(
    'none',
  );
  const isRemoteEdit =
    mode === 'edit' &&
    (editRemoteStatus === 'deployed' ||
      editRemoteStatus === 'pending' ||
      editRemoteStatus === 'failed');
  const showEgressSelect =
    (mode === 'add' && xrTargetServerId === 0) ||
    (mode === 'edit' && !isRemoteEdit && editRemoteStatus !== null);
  const deployedEgresses = useMemo(
    () => xrEgresses.filter((e) => e.status === 'deployed'),
    [xrEgresses],
  );
  const egressServerLabel = (serverId: number) => {
    const s = xrServers.find((sv) => sv.id === serverId);
    return s ? `${s.name} (${s.address})` : `#${serverId}`;
  };
  const savedInboundId = useRef<number | null>(null);
  const [scanning, setScanning] = useState(false);
  const [scanResult, setScanResult] = useState<RealityScanResult | null>(null);
  const [activeTab, setActiveTab] = useState('basic');
  const {
    fallbacks,
    hasStoredFallbacks,
    fallbacksLoaded,
    fallbackChildOptions,
    loadFallbacks,
    saveFallbacks,
    addFallback,
    updateFallback,
    removeFallback,
    moveFallback,
    addAllFallbacks,
  } = useInboundFallbacks(dbInbound, dbInbounds);

  const selectableNodes = (availableNodes || []).filter((n) => n.enable);
  const protocol = (useWatch({ control, name: 'protocol' }) ?? '') as string;
  const isNodeEligible = !!NODE_ELIGIBLE_PROTOCOLS[protocol];
  /*
   * The `node` share-address strategy only means something when the inbound can
   * actually live on a node — otherwise the node address it would resolve to is
   * always empty. Offer it only then; `listen`/`custom` work for local inbounds.
   */
  const nodeShareOptionAvailable = selectableNodes.length > 0 && isNodeEligible;
  const vlessDecryption = useWatch({ control, name: 'settings.decryption' }) ?? '';
  const vlessEncryption = useWatch({ control, name: 'settings.encryption' }) ?? '';
  const ssMethod = useWatch({ control, name: 'settings.method' });
  const isSSWith2022 = isSS2022({
    protocol,
    settings: typeof ssMethod === 'string' ? { method: ssMethod } : {},
  });
  const mixedUdpOn = (useWatch({ control, name: 'settings.udp' }) ?? false) as boolean;
  const network = (useWatch({ control, name: 'streamSettings.network' }) ?? '') as string;
  const security = (useWatch({ control, name: 'streamSettings.security' }) ?? 'none') as string;
  // 证书就绪状态（只读判定，不改原有证书逻辑）：TLS 看证书文件/内容，
  // Reality 看私钥与目标站；未就绪时 TLS / Hysteria2 在表单顶部红色提示。
  const tlsSettingsValue = useWatch({ control, name: 'streamSettings.tlsSettings' });
  const realitySettingsValue = useWatch({ control, name: 'streamSettings.realitySettings' });
  const certReady = useMemo(() => {
    if (security === 'reality') return realityReady(realitySettingsValue);
    if (security === 'tls') return tlsCertReady(tlsSettingsValue);
    return true;
  }, [security, tlsSettingsValue, realitySettingsValue]);
  const needsCertWarning = (security === 'tls' || security === 'reality') && !certReady;
  const selectedPreset = useMemo(
    () => (presetId ? findPreset(presetId) : undefined),
    [presetId],
  );

  // XRPanel 服务器与出口列表：打开时拉一次，供“部署到的服务器”与
  // “出口”下拉用。拉取失败时下拉只剩“面板本机”/“直出”，原有本地流程不受影响。
  // 编辑时同时查远程行，决定是否显示“出口”下拉。
  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    void (async () => {
      const [s, e] = await Promise.all([xrServersApi.list(), xrEgressesApi.list()]);
      if (cancelled) return;
      if (s.ok) setXrServers(s.items);
      if (e.ok) setXrEgresses(e.items);
    })();
    if (mode === 'edit' && dbInbound) {
      setEditRemoteStatus(null);
      void (async () => {
        try {
          const msg = await xrRemoteInboundsApi.get(dbInbound.id);
          if (cancelled) return;
          const st = (msg?.obj as { status?: unknown } | null)?.status;
          setEditRemoteStatus(
            msg?.success &&
              typeof st === 'string' &&
              (st === 'deployed' || st === 'pending' || st === 'failed' || st === 'migrated')
              ? (st as XrDeployStatus)
              : 'none',
          );
        } catch {
          if (!cancelled) setEditRemoteStatus('none');
        }
      })();
    } else {
      setEditRemoteStatus('none');
    }
    return () => {
      cancelled = true;
    };
    /* eslint-disable-next-line react-hooks/exhaustive-deps */
  }, [open, mode, dbInbound]);
  const streamEnabled = canEnableStream({ protocol });
  const sniffingSupported = canEnableSniffing({ protocol });
  /*
   * Wireguard (always a UDP listener) and Tunnel (dokodemo-door) expose no
   * user-selectable transport — their stream tab is just sockopt, which is all
   * Tunnel's TProxy/redirect mode needs (sockopt.tproxy). Hysteria carries its
   * own dedicated transport form. For all of these the RAW/mKCP/WS/... network
   * picker and the per-network sub-forms are hidden.
   */
  const hasSelectableTransport =
    protocol !== Protocols.HYSTERIA &&
    protocol !== Protocols.MASQUE &&
    protocol !== Protocols.WIREGUARD &&
    protocol !== Protocols.TUNNEL &&
    protocol !== Protocols.TUIC;

  const wPort = useWatch({ control, name: 'port' });
  const wListen = (useWatch({ control, name: 'listen' }) ?? '') as string;
  const isUdsListen = wListen.startsWith('/') || wListen.startsWith('@');
  const wNodeId = useWatch({ control, name: 'nodeId' }) ?? null;
  const shareAddrStrategy = useWatch({ control, name: 'shareAddrStrategy' }) ?? 'node';
  const wTag = (useWatch({ control, name: 'tag' }) ?? '') as string;
  const wSsNetwork = useWatch({ control, name: 'settings.network' });
  const wTunnelNetwork = useWatch({ control, name: 'settings.allowedNetwork' });
  const wTotal = (useWatch({ control, name: 'total' }) as number | undefined) ?? 0;
  const wExpiry = (useWatch({ control, name: 'expiryTime' }) as number | undefined) ?? 0;
  const trafficReset = useWatch({ control, name: 'trafficReset' }) ?? 'never';
  const autoTagRef = useRef(true);
  const lastWrittenTagRef = useRef('');
  const realityWatchDraft = useRef<RealityWatchEntry | null>(null);
  const currentTagInput = (): InboundTagInput => ({
    port: typeof wPort === 'number' ? wPort : 0,
    nodeId: typeof wNodeId === 'number' ? wNodeId : null,
    protocol,
    streamSettings: { network },
    settings: { network: wSsNetwork, allowedNetwork: wTunnelNetwork, udp: mixedUdpOn },
  });
  const hasVlessDecryption =
    protocol === Protocols.VLESS && vlessDecryption !== '' && vlessDecryption !== 'none';
  const isFallbackHost =
    !hasVlessDecryption &&
    (protocol === Protocols.VLESS || protocol === Protocols.TROJAN) &&
    network === 'tcp' &&
    (security === 'tls' || security === 'reality');

  const {
    genRealityKeypair,
    clearRealityKeypair,
    genMldsa65,
    clearMldsa65,
    scanRealityTarget,
    scanRealityCandidates,
    applyRealityScanResult,
    randomizeShortIds,
    randomizeSpiderX,
    getNewEchCert,
    clearEchCert,
    pinFromCert,
    pinFromRemote,
    setCertFromPanel,
    clearCertFiles,
    onSecurityChange,
  } = useSecurityActions({
    methods,
    setSaving,
    messageApi,
    modal,
    nodeId: typeof wNodeId === 'number' ? wNodeId : null,
    setScanResult,
    setScanning,
  });

  const toggleSockopt = (on: boolean) => {
    if (on) {
      setV('streamSettings.sockopt', SockoptStreamSettingsSchema.parse({}));
    } else {
      setV('streamSettings.sockopt', undefined);
    }
  };
  const wgSecretKey = useWatch({ control, name: 'settings.secretKey' });
  const wgPubKey =
    typeof wgSecretKey === 'string' && wgSecretKey.length > 0
      ? Wireguard.generateKeypair(wgSecretKey).publicKey
      : '';

  const regenInboundWg = () => {
    const kp = Wireguard.generateKeypair();
    setV('settings.secretKey', kp.privateKey);
  };

  // AmneziaWG uses the same Curve25519 keys as WireGuard, just nested under
  // settings.server instead of flat on settings — see amneziawg.ts. Unlike
  // WireGuard's Xray-native inbound (which re-derives its public key at
  // runtime and never stores one), AmneziaWG's server.publicKey is a real,
  // persisted field the Go backend reads directly, so it must be kept in
  // sync even when the user free-types a new private key instead of using
  // the regenerate button.
  const awgPrivateKey = useWatch({ control, name: 'settings.server.privateKey' });
  const awgPubKey =
    typeof awgPrivateKey === 'string' && awgPrivateKey.length > 0
      ? Wireguard.generateKeypair(awgPrivateKey).publicKey
      : '';

  useEffect(() => {
    if (protocol === Protocols.AMNEZIAWG) {
      setV('settings.server.publicKey', awgPubKey);
    }
    /* eslint-disable-next-line react-hooks/exhaustive-deps */
  }, [awgPubKey, protocol]);

  const regenInboundAwg = () => {
    const kp = Wireguard.generateKeypair();
    setV('settings.server.privateKey', kp.privateKey);
    setV('settings.server.publicKey', kp.publicKey);
  };

  // Randomizes the AmneziaWG 3.1 obfuscation set client-side; the shared
  // generator mirrors the Go backend's amneziawg.GenerateObfuscation31.
  const regenInboundAwgObfuscation = () => {
    const obf = generateAwgObfuscation();
    for (const [field, value] of Object.entries(obf)) {
      setV(`settings.server.${field}`, value);
    }
  };

  // XRPanel 协议组合一键选用（仅新建）：选一个组合，自动填协议 / 传输 /
  // 安全 / 端口建议，点保存即可。TLS / Reality 经 onSecurityChange 播种默认
  // 配置，用户仍需在「安全」页签确认证书 / 目标站；Hysteria2 即 3x-ui 的
  // hysteria 协议，走 sing-box。编辑时协议不可更改，下拉禁用。
  const applyPreset = async (id: string) => {
    setPresetId(id);
    const preset = findPreset(id);
    if (!preset || mode === 'edit') return;
    // add 模式的 protocol watcher 也会在 setValue 时跑一次级联，我们随后
    // 的赋值在它之后，最终值以这里为准。
    setV('protocol', preset.protocol);
    setV('settings', createDefaultInboundSettings(preset.protocol) ?? undefined);
    if (preset.protocol === 'shadowsocks') {
      setV('settings.method', '2022-blake3-aes-128-gcm');
    }
    if (preset.randomPort) {
      // 协议组合不再硬编码 443：先问后端按目标服务器随机挑一个空闲
      // 端口（避开已有入站、保留端口与已部署规则端口），后端不可用时
      // 本地按已有入站端口随机挑一个。后端保存时还会再校验一次。
      let port = 0;
      try {
        const msg = await xrRemoteInboundsApi.randomPresetPort(preset.id, xrTargetServerId);
        if (msg?.success) port = (msg.obj as { port?: number } | null)?.port ?? 0;
      } catch {
        port = 0;
      }
      if (!port) {
        port = randomRelayPort((dbInbounds || []).map((b) => b.port));
      }
      setV('port', port);
    } else {
      setV('port', preset.port);
    }
    if (preset.protocol === 'hysteria') {
      setV('streamSettings', {
        network: 'hysteria',
        security: 'tls',
        hysteriaSettings: HysteriaStreamSettingsSchema.parse({}),
        tlsSettings: createHysteriaTlsSettingsWithDefaultCert(),
        finalmask: {
          tcp: [],
          udp: [
            {
              type: 'salamander',
              settings: { password: RandomUtil.randomLowerAndNum(16) },
            },
          ],
        },
      });
    } else {
      setV('streamSettings', {
        network: preset.network,
        security: 'none',
        [`${preset.network}Settings`]: newStreamSlice(preset.network),
      });
      if (preset.security === 'tls' || preset.security === 'reality') {
        await onSecurityChange(preset.security);
      }
    }
  };

  const matchesVlessAuth = (
    block: { id?: string; label?: string } | undefined | null,
    authId: string,
  ) => {
    if (block?.id === authId) return true;
    const label = (block?.label || '').toLowerCase().replace(/[-_\s]/g, '');
    if (authId === 'mlkem768')
      return label.includes('mlkem768') && !label.includes('xorpub') && !label.includes('random');
    if (authId === 'x25519')
      return label.includes('x25519') && !label.includes('xorpub') && !label.includes('random');
    if (authId === 'mlkem768_xorpub') return label.includes('mlkem768') && label.includes('xorpub');
    if (authId === 'mlkem768_random') return label.includes('mlkem768') && label.includes('random');
    if (authId === 'x25519_xorpub') return label.includes('x25519') && label.includes('xorpub');
    if (authId === 'x25519_random') return label.includes('x25519') && label.includes('random');
    return false;
  };

  const getNewVlessEnc = async (authId: string) => {
    if (!authId) return;
    setSaving(true);
    try {
      const msg = await HttpUtil.get('/panel/api/server/getNewVlessEnc');
      if (!msg?.success) return;
      const obj = msg.obj as {
        auths?: { decryption: string; encryption: string; label?: string; id?: string }[];
      };
      const block = (obj.auths || []).find((a) => matchesVlessAuth(a, authId));
      if (!block) return;
      setV('settings.decryption', block.decryption);
      setV('settings.encryption', block.encryption);
    } finally {
      setSaving(false);
    }
  };

  const clearVlessEnc = () => {
    setV('settings.decryption', 'none');
    setV('settings.encryption', 'none');
  };

  const vlessAuthKind = vlessEncryptionAuthKind(
    typeof vlessEncryption === 'string' ? vlessEncryption : '',
  );
  const selectedVlessAuth = (() => {
    const enc = typeof vlessEncryption === 'string' ? vlessEncryption : '';
    if (!enc || enc === 'none') return 'None';
    if (!vlessAuthKind) return t('pages.inbounds.vlessAuthCustom');
    return t(VLESS_AUTH_LABEL_KEYS[vlessAuthKind]);
  })();

  useEffect(() => {
    if (!open) return;
    const initial =
      mode === 'edit' && dbInbound
        ? withoutClients(rawInboundToFormValues(dbInbound))
        : buildAddModeValues();
    methods.reset(initial);
    realityWatchDraft.current = null;
    savedInboundId.current = null;
    setScanResult(null);
    setPresetId('');
    setActiveTab('basic');
    // 集中式 Xray 出口初始值：编辑时取入站已存的出口（无则直出），新建时直出。
    setXrEgressServerId(mode === 'edit' && dbInbound ? dbInbound.xrEgressServerId || 0 : 0);
    const initialTag = (initial.tag ?? '') as string;
    autoTagRef.current = isAutoInboundTag(initialTag, {
      port: initial.port ?? 0,
      nodeId: initial.nodeId ?? null,
      protocol: initial.protocol,
      streamSettings: (initial.streamSettings ?? {}) as Record<string, unknown>,
      settings: (initial.settings ?? {}) as Record<string, unknown>,
    });
    lastWrittenTagRef.current = initialTag;
    if (
      mode === 'edit' &&
      dbInbound &&
      (dbInbound.protocol === Protocols.VLESS || dbInbound.protocol === Protocols.TROJAN)
    ) {
      loadFallbacks(dbInbound.id);
    } else {
      loadFallbacks(null);
    }

    /* eslint-disable-next-line react-hooks/exhaustive-deps */
  }, [open, mode, dbInbound, methods]);

  useEffect(() => {
    if (!open) return;
    if (wTag === lastWrittenTagRef.current) return;
    autoTagRef.current = isAutoInboundTag(wTag, currentTagInput());
    /* eslint-disable-next-line react-hooks/exhaustive-deps */
  }, [open, wTag]);

  useEffect(() => {
    if (!open || !autoTagRef.current) return;
    const next = composeInboundTag(currentTagInput());
    if (next !== ((getV('tag') as string | undefined) ?? '')) {
      lastWrittenTagRef.current = next;
      setV('tag', next);
    }
    /* eslint-disable-next-line react-hooks/exhaustive-deps */
  }, [open, wPort, wNodeId, protocol, network, mixedUdpOn, wSsNetwork, wTunnelNetwork]);

  /*
   * Keep the strategy value inside the visible option set: when `node` isn't
   * offered (no node, or a protocol that can't deploy to one) fall back to
   * `listen`, which yields the same link for a local inbound. Mirrors how the
   * protocol reset drops a nodeId that no longer applies.
   * Only downgrade once the inputs this decision depends on are settled, so a
   * persisted `node` strategy is never clobbered by transient mount state (#5375).
   */
  useEffect(() => {
    if (!open) return;
    if (!protocol) return;
    const current = getV('shareAddrStrategy') as InboundFormValues['shareAddrStrategy'] | undefined;
    if (protocol === Protocols.MTPROTO) {
      if (current !== 'listen') setV('shareAddrStrategy', 'listen');
      if (getV('shareAddr')) setV('shareAddr', '');
      return;
    }
    if (!availableNodesFetched) return;
    if (!nodeShareOptionAvailable && (current ?? 'node') === 'node') {
      setV('shareAddrStrategy', 'listen');
    }
    /* eslint-disable-next-line react-hooks/exhaustive-deps */
  }, [open, availableNodesFetched, protocol, nodeShareOptionAvailable, shareAddrStrategy]);

  /*
   * Protocol picker reset cascades through the form — clearing the settings DU
   * branch and dropping a nodeId that no longer applies. Only a real user
   * change (type === 'change') triggers it; programmatic setValue (advanced
   * JSON edits, open reset) must not, matching the legacy onValuesChange.
   */
  useEffect(() => {
    if (mode === 'edit') return;
    /* eslint-disable-next-line react-hooks/incompatible-library */
    const sub = methods.watch((_value, { name, type }) => {
      if (name !== 'protocol' || type !== 'change') return;
      const next = getV('protocol') as string;
      const settings = createDefaultInboundSettings(next) ?? undefined;
      setV('settings', settings);
      if (!NODE_ELIGIBLE_PROTOCOLS[next]) {
        setV('nodeId', null);
      }
      if (next !== Protocols.VLESS) {
        setV('disableFlow', false);
      }
      if (next === Protocols.HYSTERIA) {
        setV('streamSettings', {
          network: 'hysteria',
          security: 'tls',
          hysteriaSettings: HysteriaStreamSettingsSchema.parse({}),
          tlsSettings: createHysteriaTlsSettingsWithDefaultCert(),
          finalmask: {
            tcp: [],
            udp: [
              {
                type: 'salamander',
                settings: { password: RandomUtil.randomLowerAndNum(16) },
              },
            ],
          },
        });
      } else if (next === Protocols.MASQUE) {
        setV('streamSettings', {
          network: 'masque',
          security: 'tls',
          masqueSettings: { path: MASQUE_DEFAULT_PATH },
          tlsSettings: createMasqueTlsSettingsWithDefaultCert(),
        });
      } else if (next === Protocols.WIREGUARD || next === Protocols.TUNNEL) {
        setV('streamSettings', { security: 'none' });
      } else {
        const current = getV('streamSettings') as { network?: string } | undefined;
        if (current?.network === 'hysteria' || current?.network === 'masque' || !current?.network) {
          setV('streamSettings', { network: 'tcp', security: 'none', tcpSettings: {} });
        }
      }
    });
    return () => sub.unsubscribe();
    /* eslint-disable-next-line react-hooks/exhaustive-deps */
  }, [mode, methods]);

  const saveValues = async () => {
    // settings.fallbacks has no bound field; shouldUnregister=false keeps it from
    // the reset object. An edit sends no clients: the server keeps the stored ones.
    const values = methods.getValues() as InboundFormValues;
    const parsed = InboundFormSchema.safeParse(values);
    if (!parsed.success) {
      const issues = parsed.error.issues;
      setActiveTab(tabForValidationPath(issues[0].path));
      messageApi.error(formatInboundValidation(issues, values, t));
      console.error(
        '[InboundFormModal] schema validation failed:',
        issues.map((issue) => formatInboundIssue(issue, values, t)),
      );
      return;
    }
    if (saving) return;
    if (!fallbacksLoaded) {
      messageApi.error(t('pages.inbounds.fallbacks.saveFailed'));
      return;
    }
    if (!isFallbackHost && fallbacks.length > 0) {
      setActiveTab('protocol');
      messageApi.error(
        t(
          hasVlessDecryption
            ? 'pages.inbounds.fallbacks.decryptionConflict'
            : 'pages.inbounds.fallbacks.needsTls',
        ),
      );
      return;
    }
    setSaving(true);
    try {
      // Persist an explicit removal before the backend checks the new decryption setting.
      if (!isFallbackHost && hasStoredFallbacks && dbInbound) {
        if (!(await saveFallbacks(dbInbound.id))) {
          messageApi.error(t('pages.inbounds.fallbacks.saveFailed'));
          return;
        }
      }
      const existingId = mode === 'edit' ? dbInbound?.id : savedInboundId.current;
      const payload = formValuesToWirePayload(parsed.data, { omitClients: !!existingId });
      // XRPanel 远程部署：仅新建且选了服务器时带上，0 = 面板本机。
      // 部署和新建是分开的：没客户端时后端只建行、不部署；部署
      // 失败也不删行，入站列表的“部署到远程”可以重试。
      // 集中式 Xray 出口：本地入站保存时始终带 xrEgressServerId
      // （后端逐字段拷贝，漏了会把出口清零）；远程目标时不带。
      const wirePayload = buildXrInboundWirePayload(payload, {
        mode,
        xrTargetServerId,
        xrEgressServerId,
        isRemoteInbound: isRemoteEdit,
      });
      const url = existingId
        ? `/panel/api/inbounds/update/${existingId}`
        : '/panel/api/inbounds/add';
      const msg = await HttpUtil.post(url, wirePayload);
      if (msg?.success) {
        const obj = msg.obj as { id?: number; Id?: number } | null;
        const masterId = existingId ?? obj?.id ?? obj?.Id ?? 0;
        if (isFallbackHost && masterId) {
          savedInboundId.current = masterId;
          if (!(await saveFallbacks(masterId))) {
            messageApi.error(t('pages.inbounds.fallbacks.saveFailed'));
            return;
          }
        }
        const watch = realityWatchDraft.current;
        if (
          mode === 'add' &&
          masterId &&
          parsed.data.streamSettings?.security === 'reality' &&
          watch &&
          (watch.auto || watch.spares.length)
        ) {
          await HttpUtil.post(`/panel/api/realityWatch/save/${masterId}`, watch, {
            headers: { 'Content-Type': 'application/json' },
          });
        }
        onSaved();
        onClose();
      } else {
        messageApi.error(msg?.msg || t('pages.inbounds.toasts.obtain'));
      }
    } finally {
      setSaving(false);
    }
  };

  /*
   * Field errors render inline, but every tab is force-rendered, so an error on
   * a hidden tab looks like a dead Save button — jump to it and say what broke.
   */
  const submit = methods.handleSubmit(saveValues, (errors) => {
    const issue = firstRhfValidationIssue(errors);
    if (!issue) return;
    setActiveTab(tabForValidationPath(issue.path));
    messageApi.error(formatInboundIssue(issue, methods.getValues(), t));
  });

  const title =
    mode === 'edit' ? t('pages.inbounds.modifyInbound') : t('pages.inbounds.addInbound');

  const okText = mode === 'edit' ? t('pages.clients.submitEdit') : t('create');

  const basicTab = (
    <>
      <Form.Item
        label="协议组合"
        htmlFor="protocol-preset"
        tooltip="选一个组合，一键填入协议 / 传输 / 安全 / 端口建议，点保存即可。编辑时协议不可更改。"
      >
        <Select
          id="protocol-preset"
          value={presetId || undefined}
          placeholder={mode === 'edit' ? '编辑时协议不可更改' : '选择协议组合…'}
          disabled={mode === 'edit'}
          allowClear
          onClear={() => setPresetId('')}
          onChange={(v) => void applyPreset(String(v))}
          options={PROTOCOL_PRESETS.map((p) => ({ value: p.id, label: p.label }))}
        />
      </Form.Item>
      {selectedPreset && (
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 12 }}
          message={selectedPreset.hint}
          description={
            selectedPreset.singbox ? 'Hysteria2 走 sing-box，需后端 sing-box 支持。' : undefined
          }
        />
      )}
      {mode === 'add' && (
        <Form.Item
          label="部署到的服务器"
          htmlFor="xr-target-server"
          tooltip="默认面板本机，走原有本地 Xray。选 XRPanel 服务器后，入站保存到面板数据库，但配置经 SSH 下发到该服务器独立运行（不走本机 Xray）；下发失败会回滚，不会静默落到本机。分享链接地址会用该服务器的地址。"
        >
          <Select
            id="xr-target-server"
            value={xrTargetServerId}
            onChange={(v) => setXrTargetServerId(Number(v) || 0)}
            options={[
              { value: 0, label: '面板本机（本地 Xray）' },
              ...xrServers.map((sv) => ({
                value: sv.id,
                label: `${sv.name} (${sv.address})`,
              })),
            ]}
          />
        </Form.Item>
      )}
      {showEgressSelect && (
        <Form.Item
          label="出口"
          htmlFor="xr-egress-server"
          tooltip="集中式 Xray：入站跑在本机 Xray 上，流量从这里选的出口出。直出就是从面板本机直接出；选一台已部署出口的服务器，就经隧道从那台服务器出。只列已部署的出口，没有出口时先到“服务器集中管理”里建一个。"
        >
          <Select
            id="xr-egress-server"
            value={xrEgressServerId}
            onChange={(v) => setXrEgressServerId(Number(v) || 0)}
            options={[
              { value: 0, label: '直出（从面板本机出）' },
              ...deployedEgresses.map((e) => ({
                value: e.serverId,
                label: egressServerLabel(e.serverId),
              })),
            ]}
          />
        </Form.Item>
      )}
      {xrTargetServerId > 0 && mode === 'add' && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          message="将部署到远程服务器"
          description="保存后配置经 SSH 下发到所选服务器独立运行，分享链接用该服务器地址；整机中转已部署时，订阅会自动把该地址换成中转机地址，端口不变。"
        />
      )}
      {needsCertWarning && (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 12 }}
          message="证书未就绪，链接不可用"
          description={
            security === 'reality'
              ? 'Reality 私钥或目标站尚未配置，请到「安全」页签生成密钥并填写目标站；保存前不要对外分享链接。'
              : 'TLS 证书尚未配置（证书文件为空），请到「安全」页签选择或上传证书；保存前不要对外分享链接。'
          }
        />
      )}
      {mode === 'add' && (
        <FormField name="enable" label={t('enable')} valueProp="checked">
          <Switch id="inbound-enable" />
        </FormField>
      )}

      <FormField name="remark" label={t('pages.inbounds.remark')}>
        <Input />
      </FormField>

      {selectableNodes.length > 0 && isNodeEligible && (
        <FormField name="nodeId" label={t('pages.inbounds.deployTo')}>
          <Select
            showSearch
            disabled={mode === 'edit'}
            placeholder={t('pages.inbounds.localPanel')}
            allowClear
            options={selectableNodes.map((n) => ({
              value: n.id,
              // Same rule as the clone target picker: only online is
              // deployable (`unknown` = no heartbeat yet).
              label: `${n.name}${n.status === 'online' ? '' : ` (${n.status || 'offline'})`}`,
              disabled: n.status !== 'online',
            }))}
          />
        </FormField>
      )}

      <FormField name="protocol" label={t('pages.inbounds.protocol')}>
        <NativeSelect id="protocol" disabled={mode === 'edit'} options={PROTOCOL_OPTIONS} />
      </FormField>

      <FormField
        name="listen"
        label={t('pages.inbounds.address')}
        tooltip={t('pages.inbounds.form.listenHelp')}
      >
        <Input placeholder={t('pages.inbounds.monitorDesc')} />
      </FormField>

      {protocol !== Protocols.MTPROTO && (
        <>
          <FormField
            name="shareAddrStrategy"
            label={t('pages.inbounds.form.shareAddrStrategy')}
            tooltip={t('pages.inbounds.form.shareAddrStrategyHelp')}
          >
            <NativeSelect
              options={SHARE_ADDR_STRATEGIES.filter(
                (strategy) => strategy !== 'node' || nodeShareOptionAvailable,
              ).map((strategy) => ({
                value: strategy,
                label: t(`pages.inbounds.form.shareAddrStrategyOptions.${strategy}`),
              }))}
            />
          </FormField>

          {shareAddrStrategy === 'custom' && (
            <FormField
              name="shareAddr"
              label={t('pages.inbounds.form.shareAddr')}
              tooltip={t('pages.inbounds.form.shareAddrHelp')}
              rules={{
                validate: (value) =>
                  isValidShareAddrInput(String(value ?? '')) ||
                  t('pages.inbounds.form.shareAddrHelp'),
              }}
            >
              <Input placeholder="edge.example.com" />
            </FormField>
          )}
        </>
      )}

      <FormField
        name="subSortIndex"
        label={t('pages.inbounds.form.subSortIndex')}
        tooltip={t('pages.inbounds.form.subSortIndexHelp')}
      >
        <InputNumber />
      </FormField>

      <FormField
        name="excludeFromSub"
        valueProp="checked"
        label={t('pages.inbounds.form.excludeFromSub')}
        tooltip={t('pages.inbounds.form.excludeFromSubHelp')}
      >
        <Switch />
      </FormField>

      {protocol === Protocols.VLESS && (
        <FormField
          name="disableFlow"
          valueProp="checked"
          label={t('pages.inbounds.form.disableFlow')}
          tooltip={t('pages.inbounds.form.disableFlowHelp')}
        >
          <Switch />
        </FormField>
      )}

      <FormField
        name="port"
        label={t('pages.inbounds.port')}
        rules={{ validate: rhfZodValidate(InboundFormBaseSchema.shape.port) }}
      >
        <InputNumber min={isUdsListen ? 0 : 1} max={65535} />
      </FormField>

      <Form.Item
        htmlFor={`${uid}-totalFlow`}
        label={t('pages.inbounds.totalFlow')}
        tooltip={t('pages.inbounds.meansNoLimit')}
      >
        <InputNumber
          id={`${uid}-totalFlow`}
          aria-describedby={`${uid}-totalFlow-hint`}
          value={wTotal ? Math.round((wTotal / SizeFormatter.ONE_GB) * 100) / 100 : 0}
          min={0}
          step={1}
          onChange={(v) => {
            const bytes = NumberFormatter.toFixed((Number(v) || 0) * SizeFormatter.ONE_GB, 0);
            setV('total', bytes);
          }}
        />
        <span id={`${uid}-totalFlow-hint`} hidden>
          {t('pages.inbounds.meansNoLimit')}
        </span>
      </Form.Item>

      <FormField name="trafficReset" label={t('pages.inbounds.periodicTrafficResetTitle')}>
        <NativeSelect
          options={TRAFFIC_RESETS.map((r) => ({
            value: r,
            label: t(`pages.inbounds.periodicTrafficReset.${r}`),
          }))}
        />
      </FormField>

      {trafficReset === 'monthly' && (
        <FormField
          name="trafficResetDay"
          label={t('pages.inbounds.periodicTrafficResetDay')}
          rules={{ validate: rhfZodValidate(InboundDbFieldsSchema.shape.trafficResetDay) }}
        >
          <InputNumber min={1} max={31} />
        </FormField>
      )}

      {trafficReset !== 'never' && (
        <FormField
          name="preserveClientTraffic"
          valueProp="checked"
          label={t('pages.inbounds.preserveClientTraffic')}
          tooltip={
            <span style={{ whiteSpace: 'pre-line' }}>
              {t('pages.inbounds.preserveClientTrafficHelp')}
            </span>
          }
        >
          <Switch />
        </FormField>
      )}

      <Form.Item
        htmlFor={`${uid}-expiryTime`}
        label={t('pages.inbounds.expireDate')}
        tooltip={t('pages.inbounds.leaveBlankToNeverExpire')}
      >
        <DateTimePicker
          id={`${uid}-expiryTime`}
          aria-describedby={`${uid}-expiryTime-hint`}
          value={wExpiry > 0 ? dayjs(wExpiry) : null}
          onChange={(d) => setV('expiryTime', d ? d.valueOf() : 0)}
        />
        <span id={`${uid}-expiryTime-hint`} hidden>
          {t('pages.inbounds.leaveBlankToNeverExpire')}
        </span>
      </Form.Item>
    </>
  );

  const fallbacksCard = (
    <FallbacksCard
      canAdd={isFallbackHost && fallbacksLoaded}
      fallbacks={fallbacks}
      fallbackChildOptions={fallbackChildOptions}
      addFallback={addFallback}
      updateFallback={updateFallback}
      removeFallback={removeFallback}
      moveFallback={moveFallback}
      addAllFallbacks={addAllFallbacks}
    />
  );

  const protocolTab = (
    <>
      {protocol === Protocols.WIREGUARD && (
        <WireguardFields wgPubKey={wgPubKey} regenInboundWg={regenInboundWg} />
      )}

      {protocol === Protocols.AMNEZIAWG && (
        <AmneziawgFields
          awgPubKey={awgPubKey}
          regenInboundAwg={regenInboundAwg}
          regenInboundAwgObfuscation={regenInboundAwgObfuscation}
        />
      )}

      {protocol === Protocols.TUIC && <TuicFields />}

      {protocol === Protocols.MASQUE && <MasqueSettingsFields />}

      {protocol === Protocols.TUN && <TunFields />}

      {protocol === Protocols.TUNNEL && <TunnelFields />}

      {protocol === Protocols.HTTP && <HttpFields />}
      {protocol === Protocols.MIXED && <MixedFields mixedUdpOn={mixedUdpOn} />}

      {protocol === Protocols.MTPROTO && <MtprotoFields />}

      {protocol === Protocols.SHADOWSOCKS && <ShadowsocksFields isSSWith2022={isSSWith2022} />}

      {protocol === Protocols.VLESS && (
        <VlessFields
          saving={saving}
          selectedVlessAuth={selectedVlessAuth}
          vlessAuthKind={vlessAuthKind}
          network={network}
          security={security}
          getNewVlessEnc={getNewVlessEnc}
          clearVlessEnc={clearVlessEnc}
        />
      )}

      {(isFallbackHost || fallbacks.length > 0) && fallbacksCard}
      {hasVlessDecryption && (
        <Alert
          className="mt-12"
          type="warning"
          showIcon
          title={t('pages.inbounds.fallbacks.decryptionConflict')}
        />
      )}
      {(protocol === Protocols.VLESS || protocol === Protocols.TROJAN) &&
        network === 'tcp' &&
        !hasVlessDecryption &&
        !isFallbackHost && (
          <Alert
            className="mt-12"
            type="info"
            showIcon
            title={t('pages.inbounds.fallbacks.needsTls')}
          />
        )}
    </>
  );

  /*
   * Switching `network` swaps which per-network key appears on the wire. Clear
   * the old network's blob and seed the new one with schema defaults, plus the
   * FinalMask mkcp-legacy UDP mask when moving to mKCP (removed otherwise).
   */
  const onNetworkChange = (next: string) => {
    const ALL = [
      'tcpSettings',
      'kcpSettings',
      'wsSettings',
      'grpcSettings',
      'httpupgradeSettings',
      'xhttpSettings',
      'xdriveSettings',
    ];
    const current = (getV('streamSettings') as Record<string, unknown>) ?? {};
    const cleaned: Record<string, unknown> = { ...current, network: next };
    for (const k of ALL) {
      if (k !== `${next}Settings`) delete cleaned[k];
    }
    if (next === 'xdrive') {
      /* The core would read the inbound's TLS as the storage API's client TLS. */
      cleaned.security = 'none';
      delete cleaned.tlsSettings;
      delete cleaned.realitySettings;
    } else {
      delete cleaned.address;
      delete cleaned.port;
    }
    cleaned[`${next}Settings`] = newStreamSlice(next);
    if (next === 'kcp') {
      const fm = (cleaned.finalmask as Record<string, unknown> | undefined) ?? {};
      const udp = Array.isArray(fm.udp) ? (fm.udp as unknown[]) : [];
      const hasMkcp = udp.some((m) => {
        const entry = m as { type?: string };
        return entry?.type === 'mkcp-legacy';
      });
      if (!hasMkcp) {
        cleaned.finalmask = {
          ...fm,
          udp: [...udp, { type: 'mkcp-legacy', settings: { header: '', value: '' } }],
        };
      }
    } else {
      const fm = cleaned.finalmask as Record<string, unknown> | undefined;
      if (fm && Array.isArray(fm.udp)) {
        const udp = (fm.udp as unknown[]).filter(
          (m) => (m as { type?: string })?.type !== 'mkcp-legacy',
        );
        cleaned.finalmask = { ...fm, udp };
      }
    }
    /* WebSocket needs HTTP/1.1 for its handshake; the TLS default
     * ALPN ['h2','http/1.1'] makes the server negotiate h2 (see #6782). */
    if (next === 'ws' && cleaned.security === 'tls') {
      const tls = (cleaned.tlsSettings as Record<string, unknown> | undefined) ?? {};
      cleaned.tlsSettings = { ...tls, alpn: ['http/1.1'] };
    }
    setV('streamSettings', cleaned);
  };

  const streamTab = (
    <>
      {hasSelectableTransport && (
        <Form.Item htmlFor={`${uid}-network`} label={t('transmission')}>
          <NativeSelect
            id={`${uid}-network`}
            style={{ width: '75%' }}
            value={network}
            onChange={onNetworkChange}
            options={[
              { value: 'tcp', label: 'RAW' },
              { value: 'kcp', label: 'mKCP' },
              { value: 'ws', label: 'WebSocket' },
              { value: 'grpc', label: 'gRPC' },
              { value: 'httpupgrade', label: 'HTTPUpgrade' },
              { value: 'xhttp', label: 'XHTTP' },
              ...(protocol === Protocols.VLESS ? [{ value: 'xdrive', label: 'XDRIVE' }] : []),
            ]}
          />
        </Form.Item>
      )}

      {/* Inbound Hysteria stream sub-form. The transport for hysteria
          isn't user-selectable (always 'hysteria'), so the network
          dropdown is hidden above. */}
      {protocol === Protocols.HYSTERIA && <HysteriaFields />}

      {protocol === Protocols.MASQUE && <MasqueStreamFields />}

      {hasSelectableTransport && (
        <>
          {network === 'tcp' && <RawForm />}

          {network === 'ws' && <WsForm />}

          {network === 'grpc' && <GrpcForm />}

          {network === 'xhttp' && <XhttpForm />}

          {network === 'httpupgrade' && <HttpUpgradeForm />}

          {network === 'kcp' && <KcpForm />}

          {network === 'xdrive' && <XDriveForm />}
        </>
      )}

      {/* The legacy externalProxy section is replaced by the Hosts page; the
          field is still parsed/rendered for backward compatibility but is no
          longer editable here. */}

      <SockoptForm toggleSockopt={toggleSockopt} network={network} />

      {/* Transport masks don't apply to tunnel (a transparent forwarder), so
          its stream tab is just sockopt + TProxy. */}
      {protocol !== Protocols.TUNNEL && (
        <Controller
          control={control}
          name="streamSettings.finalmask"
          render={({ field }) => (
            <FinalMaskField
              key={`${protocol}:${network}`}
              value={field.value}
              onChange={field.onChange}
              network={network}
              protocol={protocol}
              side="server"
            />
          )}
        />
      )}
    </>
  );

  const tlsOk = canEnableTls({ protocol, streamSettings: { network, security } });
  const realityOk = canEnableReality({ protocol, streamSettings: { network, security } });
  const tlsOnly = protocol === Protocols.HYSTERIA || protocol === Protocols.MASQUE;

  const securityTab = (
    <>
      <Form.Item
        label={<span id={`${uid}-security-label`}>{t('pages.inbounds.securityTab')}</span>}
      >
        <Radio.Group
          aria-labelledby={`${uid}-security-label`}
          value={security}
          buttonStyle="solid"
          disabled={!tlsOk}
          onChange={(e) => onSecurityChange(e.target.value)}
        >
          {!tlsOnly && <Radio.Button value="none">{t('none')}</Radio.Button>}
          <Radio.Button value="tls">TLS</Radio.Button>
          {realityOk && <Radio.Button value="reality">Reality</Radio.Button>}
        </Radio.Group>
      </Form.Item>

      {security === 'tls' && (
        <TlsForm
          saving={saving}
          setCertFromPanel={setCertFromPanel}
          clearCertFiles={clearCertFiles}
          pinFromCert={pinFromCert}
          pinFromRemote={pinFromRemote}
          getNewEchCert={getNewEchCert}
          clearEchCert={clearEchCert}
        />
      )}

      {security === 'reality' && (
        <RealityForm
          saving={saving}
          scanning={scanning}
          scanResult={scanResult}
          scanRealityTarget={scanRealityTarget}
          scanRealityCandidates={scanRealityCandidates}
          applyRealityScanResult={applyRealityScanResult}
          randomizeShortIds={randomizeShortIds}
          randomizeSpiderX={randomizeSpiderX}
          genRealityKeypair={genRealityKeypair}
          clearRealityKeypair={clearRealityKeypair}
          genMldsa65={genMldsa65}
          clearMldsa65={clearMldsa65}
          inboundId={mode === 'edit' && dbInbound ? dbInbound.id : null}
          onNode={typeof dbInbound?.nodeId === 'number'}
          messageApi={messageApi}
          onWatchDraftChange={(entry) => {
            realityWatchDraft.current = entry;
          }}
          onWatchSwitched={(target, serverNames) => {
            methods.setValue('streamSettings.realitySettings.target', target);
            methods.setValue('streamSettings.realitySettings.serverNames', serverNames);
            setScanResult(null);
          }}
        />
      )}
    </>
  );

  const advancedTab = (
    <div className="advanced-shell">
      <div className="advanced-panel">
        <div className="advanced-panel__header">
          <div>
            <div className="advanced-panel__title">{t('pages.inbounds.advanced.title')}</div>
            <div className="advanced-panel__subtitle">{t('pages.inbounds.advanced.subtitle')}</div>
          </div>
        </div>
        <Tabs
          className="advanced-inner-tabs"
          items={[
            {
              key: 'all',
              label: t('pages.inbounds.advanced.all'),
              children: (
                <>
                  <div className="advanced-editor-meta">{t('pages.inbounds.advanced.allHelp')}</div>
                  <AdvancedAllEditor
                    streamEnabled={streamEnabled}
                    sniffingEnabled={sniffingSupported}
                  />
                </>
              ),
            },
            {
              key: 'settings',
              label: t('pages.inbounds.advanced.settings'),
              children: (
                <>
                  <div className="advanced-editor-meta">
                    {t('pages.inbounds.advanced.settingsHelp')}{' '}
                    <code>{'{ settings: { ... } }'}</code>.
                  </div>
                  <AdvancedSliceEditor
                    path="settings"
                    wrapKey="settings"
                    minHeight="320px"
                    maxHeight="540px"
                  />
                </>
              ),
            },
            ...(streamEnabled
              ? [
                  {
                    key: 'stream',
                    label: t('pages.inbounds.advanced.stream'),
                    children: (
                      <>
                        <div className="advanced-editor-meta">
                          {t('pages.inbounds.advanced.streamHelp')}{' '}
                          <code>{'{ streamSettings: { ... } }'}</code>.
                        </div>
                        <AdvancedSliceEditor
                          path="streamSettings"
                          wrapKey="streamSettings"
                          minHeight="320px"
                          maxHeight="540px"
                        />
                      </>
                    ),
                  },
                ]
              : []),
            ...(sniffingSupported
              ? [
                  {
                    key: 'sniffing',
                    label: t('pages.inbounds.advanced.sniffing'),
                    children: (
                      <>
                        <div className="advanced-editor-meta">
                          {t('pages.inbounds.advanced.sniffingHelp')}{' '}
                          <code>{'{ sniffing: { ... } }'}</code>.
                        </div>
                        <AdvancedSliceEditor
                          path="sniffing"
                          wrapKey="sniffing"
                          minHeight="240px"
                          maxHeight="420px"
                        />
                      </>
                    ),
                  },
                ]
              : []),
          ]}
        />
      </div>
    </div>
  );

  const sniffingTab = <SniffingTab />;

  return (
    <ConfigProvider virtual={false} getPopupContainer={inboundPopupContainer}>
      {messageContextHolder}
      {modalContextHolder}
      <Modal
        open={open}
        title={title}
        okText={okText}
        cancelText={t('close')}
        confirmLoading={saving}
        mask={{ closable: false }}
        width={780}
        onOk={submit}
        onCancel={onClose}
        destroyOnHidden
        modalRender={(content) => (
          <div role="presentation" onKeyDown={loopInboundFocus}>
            {content}
          </div>
        )}
      >
        <FormProvider {...methods}>
          <Form
            colon={false}
            labelCol={{ sm: { span: 8 } }}
            wrapperCol={{ sm: { span: 14 } }}
            labelWrap
          >
            <Tabs
              activeKey={activeTab}
              onChange={setActiveTab}
              items={[
                {
                  key: 'basic',
                  label: t('pages.xray.basicTemplate'),
                  children: basicTab,
                  forceRender: true,
                },
                ...((
                  [
                    Protocols.VLESS,
                    Protocols.SHADOWSOCKS,
                    Protocols.HTTP,
                    Protocols.MIXED,
                    Protocols.TUNNEL,
                    Protocols.TUN,
                    Protocols.WIREGUARD,
                    Protocols.MTPROTO,
                    Protocols.AMNEZIAWG,
                    Protocols.TUIC,
                    Protocols.MASQUE,
                  ] as string[]
                ).includes(protocol) ||
                isFallbackHost ||
                fallbacks.length > 0
                  ? [
                      {
                        key: 'protocol',
                        label: t('pages.inbounds.protocol'),
                        children: protocolTab,
                        forceRender: true,
                      },
                    ]
                  : []),
                ...(streamEnabled
                  ? [
                      {
                        key: 'stream',
                        label: t('pages.inbounds.streamTab'),
                        children: streamTab,
                        forceRender: true,
                      },
                      ...(protocol !== Protocols.WIREGUARD && protocol !== Protocols.TUNNEL
                        ? [
                            {
                              key: 'security',
                              label: t('pages.inbounds.securityTab'),
                              children: securityTab,
                              forceRender: true,
                            },
                          ]
                        : []),
                    ]
                  : []),
                ...(sniffingSupported
                  ? [
                      {
                        key: 'sniffing',
                        label: t('pages.inbounds.sniffingTab'),
                        children: sniffingTab,
                        forceRender: true,
                      },
                    ]
                  : []),
                {
                  key: 'advanced',
                  label: t('pages.xray.advancedTemplate'),
                  children: advancedTab,
                  forceRender: true,
                },
              ]}
            />
          </Form>
        </FormProvider>
      </Modal>
    </ConfigProvider>
  );
}
