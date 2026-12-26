import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type MouseEvent,
} from 'react';
import {
  createInitialSessionState,
  createStreamClient,
  createTabSync,
  type EffortSelection,
  type RouterAdapter,
  type StreamClient,
  type StreamClientSnapshot,
  type UsageUpdatePayload,
} from '@gag/ui-core';
import {
  AgentComposer,
  AgentWorkbench,
  ApprovalPromptCard,
  ArchiveLockBanner,
  ArtifactCardList,
  BranchNavigator,
  CodeDiffView,
  ExportSessionDialog,
  FeatureRail,
  FloatingCardStack,
  GagI18nProvider,
  GagPortalProvider,
  IconBranch,
  IconPlus,
  IconShare,
  IconShield,
  IconTerminal,
  MarkdownRenderer,
  MessageActionBar,
  OtherTabStreamingBanner,
  ReadOnlyShareBanner,
  RunsPanelView,
  SessionDeepLinkError,
  SessionSidebar,
  SessionTreePanel,
  ShareSessionDialog,
  SubagentTraceTree,
  TaskListCard,
  TerminalOutputCard,
  ThinkingBlock,
  ToolActivityBar,
  UsageRing,
  WorkspaceFileTree,
  getSiblingBranchInfo,
  parsePanelDeepLink,
  projectActiveBranch,
  serializePanelDeepLink,
  type ArtifactItem,
  type ComposerMode,
  type DagEntryNode,
  type DeepLinkErrorKind,
  type DiffFile,
  type FileTreeNode,
  type FloatingStackPanel,
  type RunMetricItem,
  type SendMessagePayload,
  type SessionListItem,
  type SidebarCollapseMode,
  type StarterCardItem,
  type TerminalChunk,
} from '@gag/ui';
import {
  apiArchiveSessions,
  apiCancelSession,
  apiCheckMe,
  apiCompactSession,
  apiCreateSession,
  apiDeleteSession,
  apiGetSessionDetail,
  apiGetShareSnapshot,
  apiListSessions,
  apiLogin,
  apiLogout,
  apiResolveApproval,
  apiSendTurn,
  apiSubmitFeedback,
  apiSwitchBranchHead,
  apiUpdateSessionMeta,
  createFetchSSETransport,
  readStoredAuthUser,
  type AuthUser,
} from './api.js';
import {
  buildHelpHref,
  buildLoginHref,
  buildSessionHref,
  buildShareHref,
  createBrowserRouter,
  getDocumentTitle,
  parseAppRoute,
  type AppRoute,
} from './router.js';

export {
  buildHelpHref,
  buildLoginHref,
  buildSessionHref,
  buildShareHref,
  getDocumentTitle,
  parseAppRoute,
  resolveSafeNextPath,
  type AppRoute,
} from './router.js';

export interface AppInitialFixtures {
  user?: AuthUser | null;
  sessions?: SessionListItem[];
  nodes?: DagEntryNode[];
  headId?: string | null;
  usage?: UsageUpdatePayload | null;
  diffFiles?: DiffFile[];
  fileTree?: FileTreeNode[];
  terminalChunks?: TerminalChunk[];
  deepLinkError?: DeepLinkErrorKind | null;
  loginDisabledInProd?: boolean;
  shareTitle?: string;
  shareSnapshotTime?: string;
}

export interface AppProps {
  router?: RouterAdapter;
  initialUrl?: string;
  fixtures?: AppInitialFixtures;
  disableAutoFetch?: boolean;
}

const DEFAULT_STARTER_CARDS: readonly StarterCardItem[] = [
  {
    id: 'starter-inspect',
    title: '诊断当前仓库构建状态',
    prompt: '请检查当前工作区变更并总结需要关注的构建与测试项。',
    category: '工程',
  },
  {
    id: 'starter-diff',
    title: '审查最近代码变更',
    prompt: '请审阅工作区差异，指出潜在并发竞态、边界错误与测试缺口。',
    category: '评审',
  },
  {
    id: 'starter-api',
    title: '查阅服务接口契约',
    prompt: '列出当前 gag serve 暴露的核心 /v1/* 会话控制面端点与流式事件协议。',
    category: '文档',
  },
];

const DEFAULT_CLI_REFERENCE = [
  { cmd: 'g', desc: '启动交互式 CLI 智能体会话（gag 简写入口）' },
  { cmd: 'gag serve --listen 127.0.0.1:8080', desc: '启动无头控制面与内嵌 Web 工作台（别名 gag server）' },
  { cmd: 'gag acp', desc: '通过 ACP 协议接入编辑器与外部智能体客户端' },
  { cmd: 'gag mcp serve', desc: '以 MCP 服务端暴露受控工作区与会话工具' },
  { cmd: 'g attach http://127.0.0.1:8080', desc: '多终端实时附着共享引擎会话' },
] as const;

const DEFAULT_SHORTCUT_REFERENCE = [
  { combo: 'Cmd/Ctrl + K', desc: '聚焦会话搜索与命令入口' },
  { combo: 'Cmd/Ctrl + B', desc: '展开或收起左侧会话栏' },
  { combo: 'Cmd/Ctrl + Shift + O', desc: '新建空白会话' },
  { combo: 'Alt + [ / Alt + ]', desc: '切换同一节点的兄弟分支' },
  { combo: 'Escape', desc: '按层级逐层关闭全屏、弹窗、菜单或停止输出' },
  { combo: '?', desc: '打开快捷键说明弹层（输入框与 IME 组合态自动抑制）' },
] as const;

const EMPTY_STREAM_SNAPSHOT: StreamClientSnapshot = {
  connectionStatus: 'idle',
  transport: 'sse',
  retryAttempt: 0,
  retryCount: 0,
  nextRetryAtMs: null,
  circuitBreakerStatus: null,
  appVersion: null,
  latestAppVersion: null,
  appVersionChanged: false,
  unsentDraft: '',
  coalescedDeltaCount: 0,
  coalescedBatchCount: 0,
  rejectedEventCount: 0,
  session: createInitialSessionState(),
};

function isPlainLeftClick(event: MouseEvent<HTMLAnchorElement>): boolean {
  return (
    event.button === 0 &&
    !event.metaKey &&
    !event.ctrlKey &&
    !event.shiftKey &&
    !event.altKey
  );
}

interface TopBarProps {
  route: AppRoute;
  heading: string;
  user: AuthUser | null;
  usage: UsageUpdatePayload | null;
  onNavigate: (href: string) => void;
  onLogout: () => void;
  onTriggerCompact?: (command: string, focus: string) => void | Promise<void>;
  onOpenShare?: () => void;
  onOpenExport?: () => void;
}

function AppTopBar({
  route,
  heading,
  user,
  usage,
  onNavigate,
  onLogout,
  onTriggerCompact,
  onOpenShare,
  onOpenExport,
}: TopBarProps) {
  const isWorkbench = route.kind === 'sessions' || route.kind === 'session';
  const isHelp = route.kind === 'help';
  const isLogin = route.kind === 'login';

  function handleNavClick(href: string) {
    return (event: MouseEvent<HTMLAnchorElement>) => {
      if (isPlainLeftClick(event)) {
        event.preventDefault();
        onNavigate(href);
      }
    };
  }

  return (
    <div className="gag-app-topbar" data-testid="gag-app-topbar">
      <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
        <a
          href={buildSessionHref()}
          className="gag-app-brand"
          onClick={handleNavClick(buildSessionHref())}
        >
          <svg
            width={20}
            height={20}
            viewBox="0 0 32 32"
            aria-hidden="true"
          >
            <rect x="2" y="2" width="28" height="28" rx="7" fill="currentColor" />
            <path
              d="M10 11.5L15.5 16L10 20.5"
              fill="none"
              stroke="var(--gag-text-inverse)"
              strokeWidth="2.4"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <line
              x1="16.5"
              y1="20.5"
              x2="22.5"
              y2="20.5"
              stroke="var(--gag-ai-accent)"
              strokeWidth="2.4"
              strokeLinecap="round"
            />
          </svg>
          <h1 className="gag-app-title">{heading}</h1>
        </a>

        <nav className="gag-app-nav" aria-label="主导航">
          <a
            href={buildSessionHref()}
            className="gag-app-nav-link"
            aria-current={isWorkbench ? 'page' : undefined}
            data-testid="gag-nav-workbench"
            onClick={handleNavClick(buildSessionHref())}
          >
            工作台
          </a>
          <a
            href={buildHelpHref()}
            className="gag-app-nav-link"
            aria-current={isHelp ? 'page' : undefined}
            data-testid="gag-nav-help"
            onClick={handleNavClick(buildHelpHref())}
          >
            帮助与文档
          </a>
        </nav>
      </div>

      <div className="gag-app-actions">
        {usage ? (
          <UsageRing
            usage={usage}
            canEdit={route.kind !== 'share'}
            onTriggerCompact={onTriggerCompact}
          />
        ) : null}

        {route.kind === 'session' && onOpenShare ? (
          <button
            type="button"
            className="gag-btn gag-btn-sm"
            onClick={onOpenShare}
            data-testid="gag-open-share"
          >
            <IconShare size={12} />
            <span>分享</span>
          </button>
        ) : null}

        {route.kind === 'session' && onOpenExport ? (
          <button
            type="button"
            className="gag-btn gag-btn-sm"
            onClick={onOpenExport}
            data-testid="gag-open-export"
          >
            <span>导出</span>
          </button>
        ) : null}

        {user ? (
          <>
            <span className="gag-badge" data-testid="gag-current-user">
              {user.displayName ?? user.username}
            </span>
            <button
              type="button"
              className="gag-btn gag-btn-sm"
              onClick={onLogout}
              data-testid="gag-logout-button"
            >
              <span>退出登录</span>
            </button>
          </>
        ) : (
          <a
            href={buildLoginHref(route.kind === 'session' ? buildSessionHref(route.sessionId) : undefined)}
            className="gag-app-nav-link"
            aria-current={isLogin ? 'page' : undefined}
            data-testid="gag-nav-login"
            onClick={handleNavClick(
              buildLoginHref(
                route.kind === 'session'
                  ? buildSessionHref(route.sessionId)
                  : undefined,
              ),
            )}
          >
            登录
          </a>
        )}
      </div>
    </div>
  );
}

export interface LoginViewProps {
  safeNext: string;
  initialDisabledInProd?: boolean;
  onSuccess: (user: AuthUser, nextPath: string) => void;
  onNavigate: (href: string) => void;
}

export function LoginView({
  safeNext,
  initialDisabledInProd = false,
  onSuccess,
  onNavigate,
}: LoginViewProps) {
  const [username, setUsername] = useState('');
  const [credential, setCredential] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(
    initialDisabledInProd
      ? '当前环境已关闭账户密码登录（生产安全策略），请使用统一身份认证方式。'
      : null,
  );
  const [disabledInProd, setDisabledInProd] = useState(initialDisabledInProd);
  const [fieldErrors, setFieldErrors] = useState<{
    username?: string;
    password?: string;
  }>({});

  const usernameRef = useRef<HTMLInputElement | null>(null);
  const passwordRef = useRef<HTMLInputElement | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting || disabledInProd) {
      return;
    }

    const trimmedUser = username.trim();
    const nextFieldErrors: { username?: string; password?: string } = {};
    if (trimmedUser.length === 0) {
      nextFieldErrors.username = '请输入用户名';
    }
    if (credential.length === 0) {
      nextFieldErrors.password = '请输入密码';
    }
    if (nextFieldErrors.username || nextFieldErrors.password) {
      setFieldErrors(nextFieldErrors);
      setErrorMessage('请完整填写用户名与密码。');
      if (nextFieldErrors.username) {
        usernameRef.current?.focus();
      } else {
        passwordRef.current?.focus();
      }
      return;
    }

    setFieldErrors({});
    setErrorMessage(null);
    setSubmitting(true);

    const submittedCredential = credential;
    try {
      const outcome = await apiLogin(trimmedUser, submittedCredential);
      if (outcome.ok) {
        setCredential('');
        onSuccess(outcome.user, safeNext);
        return;
      }
      if (outcome.disabledInProd) {
        setDisabledInProd(true);
      }
      setErrorMessage(outcome.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main id="gag-main-login" className="gag-login-main" tabIndex={-1}>
      <section
        className="gag-login-card"
        aria-labelledby="gag-login-heading"
        data-testid="gag-login-card"
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <IconShield size={18} />
            <h2
              id="gag-login-heading"
              style={{ margin: 0, fontSize: 'var(--gag-text-lg)' }}
            >
              账户登录
            </h2>
          </div>
          <p
            style={{
              margin: 0,
              fontSize: 'var(--gag-text-xs)',
              color: 'var(--gag-text-3)',
            }}
          >
            仅用于非生产测试环境验证；登录后将跳转至{' '}
            <code className="gag-help-code" data-testid="gag-login-next-target">
              {safeNext}
            </code>
          </p>
        </div>

        {errorMessage ? (
          <div
            id="gag-login-error"
            className="gag-banner gag-banner-danger"
            role="alert"
            data-testid="gag-login-error"
            data-login-disabled={disabledInProd ? 'true' : 'false'}
            style={{ borderRadius: 'var(--gag-radius-sm)', border: '1px solid var(--gag-danger)' }}
          >
            <span>{errorMessage}</span>
          </div>
        ) : null}

        <form
          onSubmit={(e) => void handleSubmit(e)}
          noValidate
          data-testid="gag-login-form"
          style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}
        >
          <div className="gag-form-field">
            <label htmlFor="gag-login-username" className="gag-form-label">
              用户名
            </label>
            <input
              ref={usernameRef}
              id="gag-login-username"
              name="username"
              type="text"
              className="gag-input"
              autoComplete="username"
              required
              disabled={submitting || disabledInProd}
              aria-invalid={fieldErrors.username ? 'true' : 'false'}
              aria-describedby={
                fieldErrors.username ? 'gag-login-username-err' : undefined
              }
              data-testid="gag-login-username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
            {fieldErrors.username ? (
              <span id="gag-login-username-err" className="gag-form-error">
                {fieldErrors.username}
              </span>
            ) : null}
          </div>

          <div className="gag-form-field">
            <label htmlFor="gag-login-password" className="gag-form-label">
              密码
            </label>
            <input
              ref={passwordRef}
              id="gag-login-password"
              name="password"
              type="password"
              className="gag-input"
              autoComplete="current-password"
              required
              disabled={submitting || disabledInProd}
              aria-invalid={fieldErrors.password ? 'true' : 'false'}
              aria-describedby={
                fieldErrors.password ? 'gag-login-password-err' : undefined
              }
              data-testid="gag-login-password"
              value={credential}
              onChange={(e) => setCredential(e.target.value)}
            />
            {fieldErrors.password ? (
              <span id="gag-login-password-err" className="gag-form-error">
                {fieldErrors.password}
              </span>
            ) : null}
          </div>

          <button
            type="submit"
            className="gag-btn gag-btn-primary"
            disabled={submitting || disabledInProd}
            data-testid="gag-login-submit"
          >
            {submitting ? '正在登录...' : '登录'}
          </button>
        </form>

        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            fontSize: 'var(--gag-text-xs)',
          }}
        >
          <a
            href={buildSessionHref()}
            style={{ color: 'var(--gag-text-2)' }}
            onClick={(e) => {
              if (isPlainLeftClick(e)) {
                e.preventDefault();
                onNavigate(buildSessionHref());
              }
            }}
          >
            返回工作台
          </a>
          <a
            href={buildHelpHref()}
            style={{ color: 'var(--gag-text-2)' }}
            onClick={(e) => {
              if (isPlainLeftClick(e)) {
                e.preventDefault();
                onNavigate(buildHelpHref());
              }
            }}
          >
            帮助与文档
          </a>
        </div>
      </section>
    </main>
  );
}

export interface HelpViewProps {
  onNavigate: (href: string) => void;
}

export function HelpView({ onNavigate }: HelpViewProps) {
  return (
    <main
      id="gag-main-help"
      className="gag-help-main"
      tabIndex={-1}
      data-testid="gag-help-page"
    >
      <div className="gag-help-inner">
        <section className="gag-card" aria-label="机器可读接口文档">
          <div className="gag-card-header">
            <span>接口与机器可读文档</span>
            <a
              href={buildSessionHref()}
              className="gag-btn gag-btn-sm"
              onClick={(e) => {
                if (isPlainLeftClick(e)) {
                  e.preventDefault();
                  onNavigate(buildSessionHref());
                }
              }}
            >
              返回工作台
            </a>
          </div>
          <div className="gag-card-body">
            <div className="gag-help-links">
              <a
                href="/openapi.json"
                className="gag-btn gag-btn-primary gag-btn-sm"
                data-testid="gag-help-openapi-link"
              >
                下载 OpenAPI 3.1 规范 (/openapi.json)
              </a>
              <a
                href="/usage.md"
                className="gag-btn gag-btn-sm"
                data-testid="gag-help-usage-link"
              >
                阅读 Agent 接入文档 (/usage.md)
              </a>
            </div>
            <p
              style={{
                margin: 0,
                fontSize: 'var(--gag-text-xs)',
                color: 'var(--gag-text-3)',
              }}
            >
              所有 `/v1/*` 控制面端点默认返回 `Cache-Control: private, no-store`，SSE 事件流支持 `?after_seq=` 与 `Last-Event-ID` 断点续传。
            </p>
          </div>
        </section>

        <section className="gag-card" aria-label="CLI 常用命令">
          <div className="gag-card-header">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
              <IconTerminal size={14} />
              <span>CLI 命令参考</span>
            </span>
          </div>
          <div className="gag-card-body">
            <div className="gag-table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>命令</th>
                    <th>说明</th>
                  </tr>
                </thead>
                <tbody>
                  {DEFAULT_CLI_REFERENCE.map((row) => (
                    <tr key={row.cmd}>
                      <td>
                        <code className="gag-help-code">{row.cmd}</code>
                      </td>
                      <td>{row.desc}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        <section className="gag-card" aria-label="工作台快捷键">
          <div className="gag-card-header">
            <span>快捷键参考</span>
          </div>
          <div className="gag-card-body">
            <div className="gag-table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>组合键</th>
                    <th>功能</th>
                  </tr>
                </thead>
                <tbody>
                  {DEFAULT_SHORTCUT_REFERENCE.map((item) => (
                    <tr key={item.combo}>
                      <td>
                        <kbd className="gag-badge">{item.combo}</kbd>
                      </td>
                      <td>{item.desc}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      </div>
    </main>
  );
}

export function App({
  router: externalRouter,
  initialUrl = '/sessions',
  fixtures,
  disableAutoFetch = false,
}: AppProps) {
  const router = useMemo(
    () => externalRouter ?? createBrowserRouter(initialUrl),
    [externalRouter, initialUrl],
  );

  const [currentUrl, setCurrentUrl] = useState<string>(() =>
    router.getCurrentUrl(),
  );
  const resolved = useMemo(() => parseAppRoute(currentUrl), [currentUrl]);
  const route = resolved.route;

  // Normalize `/` -> `/sessions`, legacy `?view=`, and strip sensitive query keys.
  useEffect(() => {
    if (resolved.canonicalUrl && resolved.canonicalUrl !== currentUrl) {
      router.replace(resolved.canonicalUrl);
    }
  }, [resolved.canonicalUrl, currentUrl, router]);

  // Subscribe to router history updates (`popstate`, `push`, `replace`).
  useEffect(() => {
    return router.subscribe((nextUrl) => {
      setCurrentUrl(nextUrl);
    });
  }, [router]);

  // Synchronize deterministic non-empty `document.title` on every route change.
  const pageTitle = useMemo(() => getDocumentTitle(route), [route]);
  useEffect(() => {
    if (typeof document !== 'undefined') {
      document.title = pageTitle;
    }
  }, [pageTitle]);

  const [user, setUser] = useState<AuthUser | null>(
    () => fixtures?.user ?? readStoredAuthUser(),
  );
  const [sessions, setSessions] = useState<SessionListItem[]>(
    () => fixtures?.sessions ?? [],
  );
  const [sessionsStatus, setSessionsStatus] = useState<
    'loading' | 'data' | 'empty' | 'error'
  >(fixtures ? (fixtures.sessions && fixtures.sessions.length > 0 ? 'data' : 'empty') : 'data');

  const [nodes, setNodes] = useState<DagEntryNode[]>(
    () => fixtures?.nodes ?? [],
  );
  const [headId, setHeadId] = useState<string | null>(
    () => fixtures?.headId ?? (fixtures?.nodes?.[fixtures.nodes.length - 1]?.id ?? null),
  );
  const [deepLinkError, setDeepLinkError] = useState<DeepLinkErrorKind | null>(
    () => fixtures?.deepLinkError ?? null,
  );
  const [deepLinkDetail, setDeepLinkDetail] = useState<string | undefined>(undefined);
  const [shareMeta, setShareMeta] = useState<{
    title: string;
    snapshotTime?: string;
  }>({
    title: fixtures?.shareTitle ?? (route.kind === 'share' ? `分享快照 ${route.shareId}` : ''),
    snapshotTime: fixtures?.shareSnapshotTime,
  });

  const [sidebarMode, setSidebarMode] = useState<SidebarCollapseMode>('expanded');
  const [composerMode, setComposerMode] = useState<ComposerMode>(
    () => (fixtures?.nodes && fixtures.nodes.length > 0 ? 'expanded' : 'welcome'),
  );
  const [draft, setDraft] = useState('');
  const [effort, setEffort] = useState<EffortSelection>({
    effort: 'medium',
    ultraConcurrent: false,
  });
  const [streamSnapshot, setStreamSnapshot] = useState<StreamClientSnapshot>(
    EMPTY_STREAM_SNAPSHOT,
  );
  const [otherTabStreaming, setOtherTabStreaming] = useState(false);
  const [shareDialogOpen, setShareDialogOpen] = useState(false);
  const [exportDialogOpen, setExportDialogOpen] = useState(false);
  const [fullscreen, setFullscreen] = useState(false);
  const [selectedWorkspaceFile, setSelectedWorkspaceFile] = useState<string | null>(null);
  const [workspaceSubTab, setWorkspaceSubTab] = useState<'files' | 'diff'>(() =>
    (route.kind === 'session' || route.kind === 'sessions' || route.kind === 'share') &&
    route.query['wtab'] === 'diff'
      ? 'diff'
      : 'files',
  );
  const [fileDecisions, setFileDecisions] = useState<Record<string, 'accepted' | 'rejected'>>({});
  const [hunkDecisions, setHunkDecisions] = useState<Record<string, 'accepted' | 'rejected'>>({});

  const openPanels = useMemo(() => parsePanelDeepLink(currentUrl), [currentUrl]);
  const activeSessionId = route.kind === 'session' ? route.sessionId : null;
  const activeSession = useMemo(
    () =>
      activeSessionId
        ? (sessions.find((s) => s.id === activeSessionId) ?? null)
        : null,
    [sessions, activeSessionId],
  );
  const activeSessionIdRef = useRef<string | null>(activeSessionId);
  activeSessionIdRef.current = activeSessionId;

  const streamClientRef = useRef<StreamClient | null>(null);
  const tabSync = useMemo(() => createTabSync({ namespace: 'gag' }), []);

  useEffect(() => {
    const unsubAuth = tabSync.on('auth.changed', (env) => {
      if (!env.payload.authenticated) {
        setUser(null);
      } else {
        setUser(readStoredAuthUser());
      }
    });
    const unsubCreated = tabSync.on('session.created', (env) => {
      setSessions((prev) => {
        if (prev.some((s) => s.id === env.payload.session_id)) {
          return prev;
        }
        const now = Date.now();
        return [
          {
            id: env.payload.session_id,
            title: env.payload.title ?? `会话 ${env.payload.session_id}`,
            createdAtMs: now,
            updatedAtMs: now,
          },
          ...prev,
        ];
      });
    });
    const unsubStreamStatus = tabSync.on('session.stream_status', (env) => {
      if (
        activeSessionIdRef.current &&
        env.payload.session_id === activeSessionIdRef.current
      ) {
        setOtherTabStreaming(env.payload.streaming);
      }
    });
    return () => {
      unsubAuth();
      unsubCreated();
      unsubStreamStatus();
      tabSync.close();
    };
  }, [tabSync]);

  // Verify session auth + load initial sessions list in browser.
  useEffect(() => {
    if (disableAutoFetch || typeof window === 'undefined') {
      return;
    }
    let cancelled = false;
    void (async () => {
      const me = await apiCheckMe();
      if (!cancelled && me.authenticated === true) {
        setUser(me.user);
      } else if (!cancelled && me.authenticated === false) {
        setUser(null);
      }

      if (route.kind === 'sessions' || route.kind === 'session') {
        setSessionsStatus('loading');
        const listRes = await apiListSessions();
        if (cancelled) return;
        if (listRes.status === 401) {
          setSessionsStatus('empty');
          return;
        }
        setSessions(listRes.sessions);
        setSessionsStatus(listRes.sessions.length > 0 ? 'data' : 'empty');
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [disableAutoFetch, route.kind]);

  // Load session detail & connect SSE `/v1/sessions/:id/events` on `/sessions/:id`.
  useEffect(() => {
    if (
      disableAutoFetch ||
      typeof window === 'undefined' ||
      route.kind !== 'session'
    ) {
      return;
    }

    let cancelled = false;
    setDeepLinkError(null);
    setDeepLinkDetail(undefined);
    setOtherTabStreaming(false);

    const sid = route.sessionId;
    const localKnown = sessions.some((s) => s.id === sid);

    void (async () => {
      const detail = await apiGetSessionDetail(sid);
      if (cancelled) return;
      if (detail.ok) {
        setNodes(detail.nodes);
        setHeadId(detail.headId);
        setComposerMode(detail.nodes.length > 0 ? 'expanded' : 'welcome');
        setSessions((prev) =>
          prev.some((s) => s.id === detail.session.id)
            ? prev
            : [detail.session, ...prev],
        );
      } else if (!localKnown) {
        setDeepLinkError(detail.kind);
        setDeepLinkDetail(detail.message);
      }
    })();

    const client = createStreamClient({
      url: `/v1/sessions/${encodeURIComponent(sid)}/events`,
      sessionId: sid,
      transport: 'sse',
      connect: createFetchSSETransport(),
      initialDraft: draft,
      onStateChange: (snap) => {
        if (!cancelled) {
          setStreamSnapshot(snap);
        }
      },
    });
    streamClientRef.current = client;

    const detachTab = tabSync.attachStreamClient(
      client,
      () => activeSessionIdRef.current,
      () => {
        setDeepLinkError('conv-missing');
        setDeepLinkDetail('该会话已在另一标签页被删除');
      },
    );

    const onOnline = () => client.setOnline(true);
    const onOffline = () => client.setOnline(false);
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);

    client.connect();

    return () => {
      cancelled = true;
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
      detachTab();
      client.disconnect();
      if (streamClientRef.current === client) {
        streamClientRef.current = null;
      }
    };
  }, [disableAutoFetch, route.kind, activeSessionId, tabSync]);

  // Load read-only shared snapshot on `/share/:shareId`.
  useEffect(() => {
    if (
      disableAutoFetch ||
      typeof window === 'undefined' ||
      route.kind !== 'share'
    ) {
      return;
    }
    let cancelled = false;
    setDeepLinkError(null);
    setDeepLinkDetail(undefined);
    const shareId = route.shareId;
    void (async () => {
      const res = await apiGetShareSnapshot(shareId);
      if (cancelled) return;
      if (res.ok) {
        setShareMeta({ title: res.title, snapshotTime: res.snapshotTime });
        setNodes(res.nodes);
        setHeadId(res.headId);
      } else {
        setDeepLinkError(res.kind);
        setDeepLinkDetail(res.message);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [disableAutoFetch, route.kind, route.kind === 'share' ? route.shareId : '']);

  const handleNavigate = useCallback(
    (href: string) => {
      router.push(href);
    },
    [router],
  );

  const handleLogout = useCallback(() => {
    void apiLogout().then(() => {
      setUser(null);
      tabSync.publish('auth.changed', {
        authenticated: false,
        reason: 'logout',
      });
      router.replace(buildLoginHref());
    });
  }, [router, tabSync]);

  const handleNewSession = useCallback(() => {
    void (async () => {
      const created = await apiCreateSession();
      const now = Date.now();
      const nextItem: SessionListItem = created ?? {
        id: `sess-${now.toString(36)}`,
        title: '新建会话',
        createdAtMs: now,
        updatedAtMs: now,
      };
      setSessions((prev) => [nextItem, ...prev.filter((s) => s.id !== nextItem.id)]);
      setSessionsStatus('data');
      setNodes([]);
      setHeadId(null);
      setDeepLinkError(null);
      setComposerMode('welcome');
      tabSync.publish('session.created', {
        session_id: nextItem.id,
        title: nextItem.title,
      });
      router.push(buildSessionHref(nextItem.id));
    })();
  }, [router, tabSync]);

  const handleSelectSession = useCallback(
    (sessionId: string) => {
      setDeepLinkError(null);
      router.push(buildSessionHref(sessionId));
    },
    [router],
  );

  const handleTogglePanel = useCallback(
    (panelId: string) => {
      const exists = openPanels.includes(panelId);
      const next = exists
        ? openPanels.filter((p) => p !== panelId)
        : [...openPanels, panelId];
      router.replace(serializePanelDeepLink(router.getCurrentUrl(), next));
    },
    [openPanels, router],
  );

  const handleSend = useCallback(
    async (payload: SendMessagePayload) => {
      let sid = activeSessionId;
      if (!sid) {
        const created = await apiCreateSession(payload.text.slice(0, 32));
        const now = Date.now();
        const item: SessionListItem = created ?? {
          id: `sess-${now.toString(36)}`,
          title: payload.text.slice(0, 32) || '新建会话',
          createdAtMs: now,
          updatedAtMs: now,
        };
        sid = item.id;
        setSessions((prev) => [item, ...prev.filter((s) => s.id !== item.id)]);
        setSessionsStatus('data');
        router.push(buildSessionHref(sid));
      }

      const userNode: DagEntryNode = {
        id: `msg-${Date.now().toString(36)}`,
        parentId: headId,
        role: 'user',
        content: payload.text,
        createdAt: new Date().toISOString(),
      };
      setNodes((prev) => [...prev, userNode]);
      setHeadId(userNode.id);
      setComposerMode('expanded');
      streamClientRef.current?.setUnsentDraft('');

      await apiSendTurn(sid, {
        text: payload.text,
        deliveryMode: 'immediate',
        effort: payload.effort,
        skillIds: payload.skillIds,
      });
    },
    [activeSessionId, headId, router],
  );

  const handleSendSteer = useCallback(
    async (text: string): Promise<'accepted' | 'no_active_run'> => {
      if (!activeSessionId) {
        return 'no_active_run';
      }
      const res = await apiSendTurn(activeSessionId, {
        text,
        deliveryMode: 'steer',
        effort,
      });
      return res.ok ? 'accepted' : 'no_active_run';
    },
    [activeSessionId, effort],
  );

  const handleStop = useCallback(async () => {
    if (activeSessionId) {
      await apiCancelSession(activeSessionId);
    }
  }, [activeSessionId]);

  const handleCompact = useCallback(
    async (_command: string, focus: string) => {
      if (activeSessionId) {
        await apiCompactSession(activeSessionId, focus);
      }
    },
    [activeSessionId],
  );

  const activeBranch = useMemo(
    () => projectActiveBranch(nodes, headId),
    [nodes, headId],
  );

  const isStreaming = streamSnapshot.session.status === 'streaming';
  const effectiveCanEdit =
    route.kind !== 'share' && !activeSession?.archived;
  const effectiveUsage = streamSnapshot.session.usage ?? fixtures?.usage ?? null;
  const effectiveComposerMode: ComposerMode = isStreaming
    ? 'live-steer'
    : composerMode;

  const terminalEntries = useMemo(() => {
    const fromStream = Object.values(streamSnapshot.session.toolOutputs).map(
      (out) => ({
        id: out.toolCallId,
        command: out.toolCallId,
        chunks: [
          {
            stream: out.stream === 'stderr' ? ('stderr' as const) : ('stdout' as const),
            text: out.output.full,
          },
        ],
        streaming: !out.eof,
      }),
    );
    if (fromStream.length > 0) {
      return fromStream;
    }
    if (fixtures?.terminalChunks && fixtures.terminalChunks.length > 0) {
      return [
        {
          id: 'fixture-term',
          command: 'gag test',
          chunks: fixtures.terminalChunks,
          streaming: false,
        },
      ];
    }
    return [];
  }, [streamSnapshot.session.toolOutputs, fixtures?.terminalChunks]);

  const artifactItems = useMemo<ArtifactItem[]>(() => {
    return Object.values(streamSnapshot.session.artifacts).map((art) => ({
      id: art.id,
      cardKind:
        art.kind === 'resource' ||
        art.kind === 'file' ||
        art.kind === 'command' ||
        art.kind === 'link'
          ? art.kind
          : 'file',
      title: art.title ?? art.id,
      url: art.url,
      mimeType: art.mime_type,
      sizeBytes: art.size_bytes,
    }));
  }, [streamSnapshot.session.artifacts]);

  const runMetrics = useMemo<RunMetricItem[]>(() => {
    if (!streamSnapshot.session.activeRun) {
      return [];
    }
    return [
      {
        runId: streamSnapshot.session.activeRun.runId,
        turnIndex: Math.max(1, activeBranch.length),
        cacheHitPercent: streamSnapshot.session.usageSummary?.cacheHitPercent ?? null,
        toolCallCount: Object.keys(streamSnapshot.session.steps).length,
        durationMs: streamSnapshot.session.usage?.duration_ms ?? 0,
      },
    ];
  }, [streamSnapshot.session, activeBranch.length]);

  const diffFiles = fixtures?.diffFiles ?? [];
  const fileTree = fixtures?.fileTree ?? [];

  const rightStackPanels = useMemo<FloatingStackPanel[]>(() => {
    const list: FloatingStackPanel[] = [];
    for (const panelId of openPanels) {
      if (panelId === 'tasks') {
        list.push({
          id: 'tasks',
          title: '任务列表',
          content: (
            <TaskListCard
              taskTurns={
                streamSnapshot.session.taskTurns.length > 0
                  ? streamSnapshot.session.taskTurns
                  : [streamSnapshot.session.tasks]
              }
              activeSteers={streamSnapshot.session.activeSteers}
            />
          ),
        });
      } else if (panelId === 'artifacts') {
        list.push({
          id: 'artifacts',
          title: '产物列表',
          content: <ArtifactCardList items={artifactItems} />,
        });
      } else if (panelId === 'subagents') {
        list.push({
          id: 'subagents',
          title: '子代理轨迹',
          content: (
            <SubagentTraceTree
              nodes={Object.values(streamSnapshot.session.subagents)}
              canEdit={effectiveCanEdit}
              onCancelSubagent={(subId) => {
                if (activeSessionId) {
                  void apiCancelSession(activeSessionId, subId);
                }
              }}
            />
          ),
        });
      } else if (panelId === 'runs') {
        list.push({
          id: 'runs',
          title: '运行记录',
          content: (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              <RunsPanelView runs={runMetrics} />
              {terminalEntries.map((term) => (
                <TerminalOutputCard
                  key={term.id}
                  command={term.command}
                  chunks={term.chunks}
                  streaming={term.streaming}
                />
              ))}
            </div>
          ),
        });
      } else if (panelId === 'workspace') {
        list.push({
          id: 'workspace',
          title: '工作区与代码差异',
          content: (
            <div>
              <div className="gag-section-tabs" role="tablist">
                <button
                  type="button"
                  role="tab"
                  className="gag-chip"
                  aria-selected={workspaceSubTab === 'files'}
                  aria-pressed={workspaceSubTab === 'files'}
                  onClick={() => setWorkspaceSubTab('files')}
                >
                  文件树
                </button>
                <button
                  type="button"
                  role="tab"
                  className="gag-chip"
                  aria-selected={workspaceSubTab === 'diff'}
                  aria-pressed={workspaceSubTab === 'diff'}
                  onClick={() => setWorkspaceSubTab('diff')}
                >
                  代码差异 ({diffFiles.length})
                </button>
              </div>
              {workspaceSubTab === 'files' ? (
                <WorkspaceFileTree
                  nodes={fileTree}
                  selectedPath={selectedWorkspaceFile}
                  onSelectFile={(path) => setSelectedWorkspaceFile(path)}
                />
              ) : (
                <CodeDiffView
                  files={diffFiles}
                  status={diffFiles.length > 0 ? 'data' : 'empty'}
                  canEdit={effectiveCanEdit}
                  fileDecisions={fileDecisions}
                  hunkDecisions={hunkDecisions}
                  onAcceptFile={(fp) =>
                    setFileDecisions((prev) => ({ ...prev, [fp]: 'accepted' }))
                  }
                  onRejectFile={(fp) =>
                    setFileDecisions((prev) => ({ ...prev, [fp]: 'rejected' }))
                  }
                  onAcceptHunk={(fp, hid) =>
                    setHunkDecisions((prev) => ({
                      ...prev,
                      [`${fp}:${hid}`]: 'accepted',
                    }))
                  }
                  onRejectHunk={(fp, hid) =>
                    setHunkDecisions((prev) => ({
                      ...prev,
                      [`${fp}:${hid}`]: 'rejected',
                    }))
                  }
                />
              )}
            </div>
          ),
        });
      } else if (panelId === 'tree') {
        list.push({
          id: 'tree',
          title: '分支树',
          content: (
            <SessionTreePanel
              nodes={nodes}
              headId={headId}
              canEdit={effectiveCanEdit}
              onSwitchBranch={(nodeId) => {
                setHeadId(nodeId);
                if (activeSessionId) {
                  void apiSwitchBranchHead(activeSessionId, nodeId);
                }
              }}
              onForkFromNode={(nodeId) => {
                setHeadId(nodeId);
                setComposerMode('expanded');
              }}
            />
          ),
        });
      }
    }
    return list;
  }, [
    openPanels,
    streamSnapshot.session,
    artifactItems,
    effectiveCanEdit,
    activeSessionId,
    runMetrics,
    terminalEntries,
    workspaceSubTab,
    fileTree,
    selectedWorkspaceFile,
    diffFiles,
    fileDecisions,
    hunkDecisions,
    nodes,
    headId,
  ]);

  const topHeading =
    route.kind === 'help'
      ? 'GAG · 帮助与文档'
      : route.kind === 'login'
        ? 'GAG · 账户登录'
        : route.kind === 'share'
          ? `GAG · ${shareMeta.title || route.shareId}`
          : route.kind === 'session'
            ? `GAG · ${activeSession?.title ?? route.sessionId}`
            : 'GAG 工作台';

  if (route.kind === 'login') {
    return (
      <GagI18nProvider locale="zh-CN">
        <GagPortalProvider>
          <div className="gag-root gag-app-shell" data-route-kind="login">
            <AppTopBar
              route={route}
              heading={topHeading}
              user={user}
              usage={null}
              onNavigate={handleNavigate}
              onLogout={handleLogout}
            />
            <LoginView
              safeNext={route.next}
              initialDisabledInProd={fixtures?.loginDisabledInProd}
              onSuccess={(loggedInUser, nextPath) => {
                setUser(loggedInUser);
                tabSync.publish('auth.changed', { authenticated: true });
                router.replace(nextPath);
              }}
              onNavigate={handleNavigate}
            />
          </div>
        </GagPortalProvider>
      </GagI18nProvider>
    );
  }

  if (route.kind === 'help') {
    return (
      <GagI18nProvider locale="zh-CN">
        <GagPortalProvider>
          <div className="gag-root gag-app-shell" data-route-kind="help">
            <AppTopBar
              route={route}
              heading={topHeading}
              user={user}
              usage={null}
              onNavigate={handleNavigate}
              onLogout={handleLogout}
            />
            <HelpView onNavigate={handleNavigate} />
          </div>
        </GagPortalProvider>
      </GagI18nProvider>
    );
  }

  if (route.kind === 'not-found') {
    return (
      <GagI18nProvider locale="zh-CN">
        <GagPortalProvider>
          <div className="gag-root gag-app-shell" data-route-kind="not-found">
            <AppTopBar
              route={route}
              heading={topHeading}
              user={user}
              usage={null}
              onNavigate={handleNavigate}
              onLogout={handleLogout}
            />
            <main id="gag-main-not-found" className="gag-help-main" tabIndex={-1}>
              <SessionDeepLinkError
                kind="conv-missing"
                detail={`未匹配路径：${route.path}`}
                onBackToList={() => handleNavigate(buildSessionHref())}
                onNewSession={handleNewSession}
              />
            </main>
          </div>
        </GagPortalProvider>
      </GagI18nProvider>
    );
  }

  // Workbench view (`/sessions`, `/sessions/:id`, `/share/:shareId`)
  const banners = (
    <>
      {route.kind === 'share' && !deepLinkError ? (
        <ReadOnlyShareBanner
          title={shareMeta.title || `分享快照 ${route.shareId}`}
          snapshotTime={shareMeta.snapshotTime}
          onForkSnapshot={handleNewSession}
        />
      ) : null}
      {activeSession?.archived ? (
        <ArchiveLockBanner
          canEdit={route.kind !== 'share'}
          onRestore={() => {
            if (!activeSessionId) return;
            setSessions((prev) =>
              prev.map((s) =>
                s.id === activeSessionId ? { ...s, archived: false } : s,
              ),
            );
            void apiArchiveSessions([activeSessionId], false);
          }}
        />
      ) : null}
      {otherTabStreaming ? <OtherTabStreamingBanner /> : null}
    </>
  );

  const transcriptContent = deepLinkError ? (
    <SessionDeepLinkError
      kind={deepLinkError}
      detail={deepLinkDetail}
      onRetry={() => {
        setDeepLinkError(null);
        router.replace(currentUrl);
      }}
      onBackToList={() => handleNavigate(buildSessionHref())}
      onNewSession={route.kind !== 'share' ? handleNewSession : undefined}
    />
  ) : (
    <>
      {activeBranch.length === 0 && !streamSnapshot.session.activeRun ? (
        <section className="gag-empty-welcome" data-testid="gag-empty-workbench">
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '8px',
            }}
          >
            <strong>
              {activeSession
                ? activeSession.title
                : sessionsStatus === 'empty'
                  ? '暂无历史会话，开始新对话'
                  : '选择左侧会话或新建会话'}
            </strong>
            {route.kind !== 'share' ? (
              <button
                type="button"
                className="gag-btn gag-btn-primary gag-btn-sm"
                onClick={handleNewSession}
              >
                <IconPlus size={12} />
                <span>新建会话</span>
              </button>
            ) : null}
          </div>
          <p
            style={{
              margin: 0,
              fontSize: 'var(--gag-text-sm)',
              color: 'var(--gag-text-2)',
            }}
          >
            在下方输入框提交指令，或通过右侧功能栏查看任务、产物、分支树与代码差异。
          </p>
        </section>
      ) : null}

      {activeBranch.map((node) => {
        const siblingInfo = getSiblingBranchInfo(nodes, node.id);
        const isUser = node.role === 'user';
        return (
          <article
            key={node.id}
            id={`msg-${node.id}`}
            className={isUser ? 'gag-msg-card gag-msg-user' : 'gag-msg-card'}
            data-message-id={node.id}
            data-message-role={node.role}
          >
            <div className="gag-msg-header">
              <span className="gag-msg-role">
                {isUser ? '用户' : node.role === 'assistant' ? '助手' : node.role}
              </span>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                {siblingInfo.total > 1 ? (
                  <BranchNavigator
                    currentIndex={siblingInfo.index}
                    total={siblingInfo.total}
                    prevId={siblingInfo.prevId}
                    nextId={siblingInfo.nextId}
                    onSelectBranch={(targetId) => {
                      setHeadId(targetId);
                      if (activeSessionId) {
                        void apiSwitchBranchHead(activeSessionId, targetId);
                      }
                    }}
                  />
                ) : null}
                {node.createdAt ? (
                  <span className="gag-tabular">{node.createdAt}</span>
                ) : null}
              </div>
            </div>

            {node.thinking ? (
              <ThinkingBlock
                thinking={node.thinking}
                firstContentReceived={node.content.length > 0}
              />
            ) : null}

            {node.toolSteps?.map((step, idx) => (
              <ToolActivityBar key={step.step_id ?? idx} step={step} />
            ))}

            <MarkdownRenderer content={node.content} />

            {node.role === 'user' || node.role === 'assistant' ? (
              <MessageActionBar
                messageId={node.id}
                role={node.role}
                content={node.content}
                canEdit={effectiveCanEdit}
                onCopyAnchor={(msgId) => {
                  const anchored = buildSessionHref(
                    activeSessionId,
                    route.kind === 'session' ? route.query : {},
                    `msg-${msgId}`,
                  );
                  router.replace(anchored);
                }}
                onEditAndFork={() => {
                  setDraft(node.content);
                  setComposerMode('expanded');
                }}
                onSubmitFeedback={(fb) => {
                  if (activeSessionId) {
                    return apiSubmitFeedback(activeSessionId, fb);
                  }
                  return undefined;
                }}
              />
            ) : null}
          </article>
        );
      })}

      {/* Live streaming turn projection */}
      {streamSnapshot.session.activeRun ? (
        <article
          className="gag-msg-card"
          data-active-run-id={streamSnapshot.session.activeRun.runId}
        >
          <div className="gag-msg-header">
            <span className="gag-msg-role">助手</span>
            <span className="gag-badge gag-badge-accent">
              {streamSnapshot.session.activeRun.status}
            </span>
          </div>
          {streamSnapshot.session.activeRun.thinking.preview ? (
            <ThinkingBlock
              thinking={streamSnapshot.session.activeRun.thinking.preview}
              firstContentReceived={
                streamSnapshot.session.activeRun.firstContentReceived
              }
            />
          ) : null}
          {Object.values(streamSnapshot.session.steps).map((step, idx) => (
            <ToolActivityBar key={step.step_id ?? idx} step={step} />
          ))}
          {terminalEntries.map((term) => (
            <TerminalOutputCard
              key={term.id}
              command={term.command}
              chunks={term.chunks}
              streaming={term.streaming}
            />
          ))}
          {Object.values(streamSnapshot.session.pendingApprovals).map((req) => (
            <ApprovalPromptCard
              key={req.request_id}
              request={req}
              canEdit={effectiveCanEdit}
              onDecideItem={(reqId, itemId, decision) => {
                if (activeSessionId) {
                  void apiResolveApproval(activeSessionId, reqId, decision, itemId);
                }
              }}
              onDecideBatch={(reqId, decision) => {
                if (activeSessionId) {
                  void apiResolveApproval(activeSessionId, reqId, decision);
                }
              }}
            />
          ))}
          {streamSnapshot.session.activeRun.content.preview ? (
            <MarkdownRenderer
              content={streamSnapshot.session.activeRun.content.preview}
            />
          ) : null}
        </article>
      ) : null}
    </>
  );

  return (
    <div className="gag-app-shell" data-route-kind={route.kind}>
      <AgentWorkbench
        locale="zh-CN"
        router={router}
        streamSnapshot={streamSnapshot}
        onRetryNow={() => streamClientRef.current?.retryNow()}
        onRelogin={(creds) => {
          if (creds) {
            void apiLogin(creds.username, creds.password).then((res) => {
              if (res.ok) {
                setUser(res.user);
                streamClientRef.current?.resetCircuitBreaker();
                streamClientRef.current?.connect();
              }
            });
          } else {
            router.push(buildLoginHref(currentUrl));
          }
        }}
        sidebarHidden={route.kind === 'share' || sidebarMode === 'hidden'}
        sidebarCollapsed={sidebarMode === 'rail'}
        onToggleSidebar={() =>
          setSidebarMode((prev) => (prev === 'expanded' ? 'rail' : 'expanded'))
        }
        onNewSession={route.kind !== 'share' ? handleNewSession : undefined}
        header={
          <AppTopBar
            route={route}
            heading={topHeading}
            user={user}
            usage={effectiveUsage}
            onNavigate={handleNavigate}
            onLogout={handleLogout}
            onTriggerCompact={handleCompact}
            onOpenShare={() => setShareDialogOpen(true)}
            onOpenExport={() => setExportDialogOpen(true)}
          />
        }
        banners={banners}
        sidebar={
          route.kind !== 'share' ? (
            <SessionSidebar
              sessions={sessions}
              activeSessionId={activeSessionId}
              collapseMode={sidebarMode}
              onCollapseModeChange={setSidebarMode}
              canEdit={effectiveCanEdit}
              router={router}
              onNewSession={handleNewSession}
              onSelectSession={handleSelectSession}
              onRenameSession={(sid, newTitle) => {
                setSessions((prev) =>
                  prev.map((s) => (s.id === sid ? { ...s, title: newTitle } : s)),
                );
                void apiUpdateSessionMeta(sid, { title: newTitle });
              }}
              onTogglePin={(sid, pinned) => {
                setSessions((prev) =>
                  prev.map((s) => (s.id === sid ? { ...s, pinned } : s)),
                );
                void apiUpdateSessionMeta(sid, { pinned });
              }}
              onToggleStar={(sid, starred) => {
                setSessions((prev) =>
                  prev.map((s) => (s.id === sid ? { ...s, starred } : s)),
                );
                void apiUpdateSessionMeta(sid, { starred });
              }}
              onArchiveSessions={(ids) => {
                const set = new Set(ids);
                setSessions((prev) =>
                  prev.map((s) => (set.has(s.id) ? { ...s, archived: true } : s)),
                );
                void apiArchiveSessions(ids, true);
              }}
              onRestoreSessions={(ids) => {
                const set = new Set(ids);
                setSessions((prev) =>
                  prev.map((s) => (set.has(s.id) ? { ...s, archived: false } : s)),
                );
                void apiArchiveSessions(ids, false);
              }}
              onDeleteSessions={(ids, opts) => {
                const set = new Set(ids);
                setSessions((prev) => prev.filter((s) => !set.has(s.id)));
                for (const id of ids) {
                  void apiDeleteSession(id, opts.deleteShare);
                  tabSync.publish('session.deleted', {
                    session_id: id,
                    share_revoked: opts.deleteShare,
                  });
                }
                if (activeSessionId && set.has(activeSessionId)) {
                  router.push(buildSessionHref());
                }
              }}
              onReorderSessions={(reordered) => setSessions(reordered)}
            />
          ) : undefined
        }
        transcriptStatus={
          sessionsStatus === 'loading' && activeBranch.length === 0 && !deepLinkError
            ? 'loading'
            : 'data'
        }
        transcript={transcriptContent}
        composer={
          !deepLinkError ? (
            <AgentComposer
              mode={effectiveComposerMode}
              onModeChange={setComposerMode}
              value={draft}
              onChange={(val) => {
                setDraft(val);
                streamClientRef.current?.setUnsentDraft(val);
              }}
              canEdit={effectiveCanEdit}
              isStreaming={isStreaming}
              usage={effectiveUsage}
              compaction={streamSnapshot.session.compaction}
              starterCards={DEFAULT_STARTER_CARDS}
              effort={effort}
              onEffortChange={setEffort}
              onSend={handleSend}
              onSendSteer={handleSendSteer}
              onStop={handleStop}
              onTriggerCompact={handleCompact}
            />
          ) : undefined
        }
        rightStackOpen={rightStackPanels.length > 0}
        rightStack={
          <FloatingCardStack
            panels={rightStackPanels}
            onClosePanel={handleTogglePanel}
          />
        }
        rightRail={
          <FeatureRail
            openPanels={openPanels}
            fullscreen={fullscreen}
            onTogglePanel={handleTogglePanel}
            onToggleFullscreen={() => setFullscreen((prev) => !prev)}
            onOpenMoreMenu={() => handleNavigate(buildHelpHref())}
            router={router}
          />
        }
      />

      {activeSessionId ? (
        <>
          <ShareSessionDialog
            open={shareDialogOpen}
            onCreateShare={() => buildShareHref(`sh-${activeSessionId}`)}
            onRevokeShare={() => undefined}
            onClose={() => setShareDialogOpen(false)}
          />
          <ExportSessionDialog
            open={exportDialogOpen}
            meta={{
              sessionId: activeSessionId,
              title: activeSession?.title ?? activeSessionId,
            }}
            nodes={nodes}
            headId={headId}
            onClose={() => setExportDialogOpen(false)}
          />
        </>
      ) : null}

      {/* Keep IconBranch referenced cleanly for workspace panel accessibility */}
      <span className="gag-visually-hidden" aria-hidden="true">
        <IconBranch size={12} />
      </span>
    </div>
  );
}
