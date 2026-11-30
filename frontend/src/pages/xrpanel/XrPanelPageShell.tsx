// XRPanel 页面的共享外壳：与其它页面一致的侧边栏 + 内容区 + 标题卡片，
// 外加后端未就绪提示（XRPanel Go 后端待联调时如实展示，不伪造数据）。
import type { ReactNode } from 'react';
import { Alert, Card, ConfigProvider, Layout, Typography } from 'antd';
import AppSidebar from '@/layouts/AppSidebar';
import { useTheme } from '@/hooks/useTheme';

export default function XrPanelPageShell({
  title,
  description,
  backendReady,
  backendHint,
  extra,
  extraPosition = 'top',
  children,
}: {
  title: string;
  description?: string;
  /** null = 加载中；false = 后端接口未就绪（待联调）；true = 已连通 */
  backendReady?: boolean | null;
  backendHint?: string;
  extra?: ReactNode;
  /** 'top'（默认）= extra 在标题卡片右上角；'bottom' = extra 放在
   * 说明文字那一行右侧，与说明文字右对齐。 */
  extraPosition?: 'top' | 'bottom';
  children: ReactNode;
}) {
  const { isDark, isUltra, antdThemeConfig } = useTheme();
  const header = (
    <>
      <Typography.Title level={4} style={{ margin: 0 }}>
        {title}
      </Typography.Title>
      {description ? (
        <Typography.Paragraph type="secondary" style={{ margin: '4px 0 0' }}>
          {description}
        </Typography.Paragraph>
      ) : null}
    </>
  );
  return (
    <ConfigProvider theme={antdThemeConfig}>
      <Layout className={`xrpanel-page${isDark ? ' is-dark' : ''}${isUltra ? ' is-ultra' : ''}`}>
        <AppSidebar />
        <Layout className="content-shell">
          <Layout.Content id="content-layout" className="content-area">
            {extraPosition === 'bottom' ? (
              <Card size="small" style={{ marginBottom: 16 }}>
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'flex-end',
                    justifyContent: 'space-between',
                    gap: 16,
                  }}
                >
                  <div style={{ minWidth: 0 }}>{header}</div>
                  {extra ? <div style={{ flexShrink: 0 }}>{extra}</div> : null}
                </div>
              </Card>
            ) : (
              <Card size="small" style={{ marginBottom: 16 }} extra={extra}>
                {header}
              </Card>
            )}
            {backendReady === false ? (
              <Alert
                type="warning"
                showIcon
                style={{ marginBottom: 16 }}
                message="XRPanel 后端未就绪（待联调）"
                description={
                  backendHint ||
                  '约定接口 /panel/api/xrpanel/* 暂未返回数据，页面按约定展示；后端就绪后自动恢复，不显示假数据。'
                }
              />
            ) : null}
            {children}
          </Layout.Content>
        </Layout>
      </Layout>
    </ConfigProvider>
  );
}
