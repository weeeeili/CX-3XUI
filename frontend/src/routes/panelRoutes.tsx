import { lazy } from 'react';
import type { ComponentType } from 'react';
import {
  ApiOutlined,
  CloudServerOutlined,
  ClusterOutlined,
  CodeOutlined,
  DashboardOutlined,
  ExportOutlined,
  GlobalOutlined,
  ImportOutlined,
  SettingOutlined,
  SwapOutlined,
  TagsOutlined,
  TeamOutlined,
  ToolOutlined,
} from '@ant-design/icons';

const IndexPage = lazy(() => import('@/pages/index/IndexPage'));
const InboundsPage = lazy(() => import('@/pages/inbounds/InboundsPage'));
const ClientsPage = lazy(() => import('@/pages/clients/ClientsPage'));
const GroupsPage = lazy(() => import('@/pages/groups/GroupsPage'));
const NodesPage = lazy(() => import('@/pages/nodes/NodesPage'));
const HostsPage = lazy(() => import('@/pages/hosts/HostsPage'));
const SettingsPage = lazy(() => import('@/pages/settings/SettingsPage'));
const XrayPage = lazy(() => import('@/pages/xray/XrayPage'));
const ApiDocsPage = lazy(() => import('@/pages/api-docs/ApiDocsPage'));
// XRPanel 中转页面（前端模块；后端接口 /panel/api/xrpanel/* 待联调）。
const XrServersPage = lazy(() => import('@/pages/xrpanel/ServersPage'));
const XrRelayPage = lazy(() => import('@/pages/xrpanel/RelayPage'));
const XrSocks5Page = lazy(() => import('@/pages/xrpanel/Socks5Page'));
const XrNginxPage = lazy(() => import('@/pages/xrpanel/NginxPage'));

export interface PanelRoute {
  path: string;
  titleKey: string;
  icon: ComponentType;
  component: ComponentType;
}

// The router, the sidebar, the page titles and the command palette all read this list, so a
// page cannot go missing from one of them.
export const PANEL_ROUTES: PanelRoute[] = [
  { path: '/', titleKey: 'menu.dashboard', icon: DashboardOutlined, component: IndexPage },
  { path: '/inbounds', titleKey: 'menu.inbounds', icon: ImportOutlined, component: InboundsPage },
  { path: '/clients', titleKey: 'menu.clients', icon: TeamOutlined, component: ClientsPage },
  { path: '/groups', titleKey: 'menu.groups', icon: TagsOutlined, component: GroupsPage },
  { path: '/nodes', titleKey: 'menu.nodes', icon: ClusterOutlined, component: NodesPage },
  { path: '/hosts', titleKey: 'menu.hosts', icon: GlobalOutlined, component: HostsPage },
  { path: '/outbound', titleKey: 'menu.outbounds', icon: ExportOutlined, component: XrayPage },
  { path: '/routing', titleKey: 'menu.routing', icon: SwapOutlined, component: XrayPage },
  { path: '/settings', titleKey: 'menu.settings', icon: SettingOutlined, component: SettingsPage },
  { path: '/xray', titleKey: 'menu.xray', icon: ToolOutlined, component: XrayPage },
  { path: '/api-docs', titleKey: 'menu.apiDocs', icon: ApiOutlined, component: ApiDocsPage },
  // XRPanel 中转：titleKey 是 menu.* 翻译 key（不要用中文原文当 key，
  // 裸中文 key 既过不了 i18n 死键检查，也没法补齐 14 个语言）。
  { path: '/xrpanel/servers', titleKey: 'menu.xrServers', icon: CloudServerOutlined, component: XrServersPage },
  { path: '/xrpanel/relay', titleKey: 'menu.xrRelay', icon: SwapOutlined, component: XrRelayPage },
  { path: '/xrpanel/socks5', titleKey: 'menu.xrSocks5', icon: GlobalOutlined, component: XrSocks5Page },
  { path: '/xrpanel/nginx', titleKey: 'menu.xrNginx', icon: CodeOutlined, component: XrNginxPage },
];

export const PANEL_ROUTE_PATHS = PANEL_ROUTES.map((route) => route.path);

export const PANEL_TITLE_KEYS: Record<string, string> = Object.fromEntries(
  PANEL_ROUTES.map((route) => [route.path, route.titleKey]),
);
