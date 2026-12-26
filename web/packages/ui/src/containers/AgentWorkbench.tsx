import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import {
  createEscapeChain,
  createScrollEngine,
  WORKBENCH_ESCAPE_LEVELS,
  type EscapeChain,
  type RouterAdapter,
  type ScrollEngine,
  type StreamClientSnapshot,
  type WorkbenchEscapeLevel,
} from '@gag/ui-core';
import { GagI18nProvider, useGagT, type GagLocale } from '../i18n.js';
import { IconChevronDown } from '../icons.js';
import { GagPortalProvider, useReducedMotion } from '../portal.js';
import { AsyncStateView, SkipToContent, type AsyncViewStatus } from './AsyncStateView.js';
import {
  ConnectionStatusBanner,
  type InlineReloginCredentials,
} from './ConnectionStatusBanner.js';
import { ShortcutRegistry, type ShortcutDefinition } from './ShortcutRegistry.js';

export interface AgentWorkbenchProps {
  locale?: GagLocale;
  messages?: Readonly<Record<string, string>>;
  reducedMotion?: boolean;
  mainId?: string;
  urlPrefix?: string;
  preserveParams?: boolean | readonly string[];
  router?: RouterAdapter;
  escapeChain?: EscapeChain<WorkbenchEscapeLevel>;
  scrollEngine?: ScrollEngine;
  streamSnapshot?: StreamClientSnapshot;
  chunkLoadError?: boolean;
  onRetryNow?: () => void;
  onRelogin?: (credentials?: InlineReloginCredentials) => void | Promise<void>;
  onRefreshApp?: () => void;
  sidebar?: ReactNode;
  sidebarCollapsed?: boolean;
  sidebarHidden?: boolean;
  header?: ReactNode;
  banners?: ReactNode;
  transcriptStatus?: AsyncViewStatus;
  transcriptError?: string;
  onRetryTranscript?: () => void;
  transcript?: ReactNode;
  composer?: ReactNode;
  composerExpanded?: boolean;
  rightStack?: ReactNode;
  rightStackOpen?: boolean;
  rightRail?: ReactNode;
  chromeHidden?: boolean;
  onChromeHiddenChange?: (hidden: boolean) => void;
  onGlobalSearch?: () => void;
  onToggleSidebar?: () => void;
  onNewSession?: () => void;
  extraShortcuts?: readonly ShortcutDefinition[];
  className?: string;
}

function AgentWorkbenchInner(props: AgentWorkbenchProps) {
  const {
    reducedMotion,
    mainId = 'gag-main-conversation',
    urlPrefix,
    escapeChain: externalEscapeChain,
    scrollEngine: externalScrollEngine,
    streamSnapshot,
    chunkLoadError = false,
    onRetryNow,
    onRelogin,
    onRefreshApp,
    sidebar,
    sidebarHidden = false,
    header,
    banners,
    transcriptStatus = 'data',
    transcriptError,
    onRetryTranscript,
    transcript,
    composer,
    composerExpanded = false,
    rightStack,
    rightStackOpen = false,
    rightRail,
    chromeHidden: controlledChromeHidden,
    onChromeHiddenChange,
    onGlobalSearch,
    onToggleSidebar,
    onNewSession,
    extraShortcuts,
    className,
  } = props;

  const t = useGagT();
  const isReducedMotion = useReducedMotion(reducedMotion);
  const escapeChain = useMemo(
    () =>
      externalEscapeChain ??
      createEscapeChain<WorkbenchEscapeLevel>({
        levels: WORKBENCH_ESCAPE_LEVELS,
      }),
    [externalEscapeChain],
  );
  const scrollEngine = useMemo(
    () => externalScrollEngine ?? createScrollEngine(),
    [externalScrollEngine],
  );

  const [internalChromeHidden, setInternalChromeHidden] = useState(false);
  const chromeHidden = controlledChromeHidden ?? internalChromeHidden;
  const setChromeHidden = (next: boolean) => {
    setInternalChromeHidden(next);
    onChromeHiddenChange?.(next);
  };

  const [scrollSnap, setScrollSnap] = useState(() => scrollEngine.getSnapshot());
  const logRef = useRef<HTMLDivElement | null>(null);
  const sidebarHostRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    scrollEngine.setComposerExpanded(composerExpanded);
    setScrollSnap(scrollEngine.getSnapshot());
  }, [composerExpanded, scrollEngine]);

  useEffect(() => {
    return scrollEngine.subscribe((snap) => setScrollSnap(snap));
  }, [scrollEngine]);

  useEffect(() => {
    const el = sidebarHostRef.current as (HTMLDivElement & { inert?: boolean }) | null;
    if (!el) {
      return;
    }
    el.inert = sidebarHidden;
    if (sidebarHidden) {
      el.setAttribute('inert', '');
    } else {
      el.removeAttribute('inert');
    }
  }, [sidebarHidden]);

  function handleTranscriptScroll() {
    const el = logRef.current;
    if (!el) {
      return;
    }
    scrollEngine.onScroll({
      scrollTop: el.scrollTop,
      scrollHeight: el.scrollHeight,
      clientHeight: el.clientHeight,
    });
  }

  function handleScrollToBottom() {
    scrollEngine.scrollToBottom();
    const el = logRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }

  return (
    <ShortcutRegistry
      escapeChain={escapeChain}
      onGlobalSearch={onGlobalSearch}
      onToggleSidebar={onToggleSidebar}
      onNewSession={onNewSession}
      onRestoreChrome={() => setChromeHidden(false)}
      extraShortcuts={extraShortcuts}
    >
      <div
        className={`gag-root gag-workbench ${className ?? ''}`.trim()}
        data-reduced-motion={isReducedMotion ? 'true' : 'false'}
        data-stack-open={rightStackOpen ? 'true' : 'false'}
        data-chrome-hidden={chromeHidden ? 'true' : 'false'}
        data-url-prefix={urlPrefix ?? ''}
      >
        <SkipToContent targetId={mainId} />

        {streamSnapshot ? (
          <ConnectionStatusBanner
            connectionStatus={streamSnapshot.connectionStatus}
            nextRetryAtMs={streamSnapshot.nextRetryAtMs}
            circuitBreakerStatus={streamSnapshot.circuitBreakerStatus}
            appVersionChanged={streamSnapshot.appVersionChanged}
            latestAppVersion={streamSnapshot.latestAppVersion}
            chunkLoadError={chunkLoadError}
            preservedDraft={streamSnapshot.unsentDraft}
            onRetryNow={onRetryNow}
            onRelogin={onRelogin}
            onRefreshApp={onRefreshApp}
          />
        ) : null}

        {header ? <header className="gag-chrome-collapsible">{header}</header> : null}
        {banners}

        <div className="gag-workbench-body">
          {sidebar ? (
            <div
              ref={sidebarHostRef}
              aria-hidden={sidebarHidden || undefined}
              data-sidebar-hidden={sidebarHidden ? 'true' : 'false'}
              style={sidebarHidden ? { display: 'none' } : undefined}
              inert={sidebarHidden || undefined}
            >
              {sidebar}
            </div>
          ) : null}

          <main id={mainId} className="gag-workbench-main" tabIndex={-1}>
            <div
              ref={logRef}
              className="gag-transcript-scroll"
              role="log"
              aria-live="polite"
              aria-label={t('Conversation transcript')}
              onScroll={handleTranscriptScroll}
              data-scroll-pinned={scrollSnap.pinned ? 'true' : 'false'}
            >
              <div className="gag-transcript-inner">
                <AsyncStateView
                  status={transcriptStatus}
                  errorMessage={transcriptError}
                  onRetry={onRetryTranscript}
                >
                  {transcript}
                </AsyncStateView>
              </div>
            </div>

            {scrollSnap.showScrollToBottom ? (
              <div
                style={{
                  position: 'absolute',
                  right: '24px',
                  bottom: '84px',
                  zIndex: 20,
                }}
              >
                <button
                  type="button"
                  className="gag-btn"
                  onClick={handleScrollToBottom}
                  data-scroll-to-bottom="true"
                >
                  <IconChevronDown size={14} />
                  <span>{t('Scroll to bottom')}</span>
                </button>
              </div>
            ) : null}

            {composer ? <div className="gag-composer-wrap">{composer}</div> : null}
          </main>

          {rightStackOpen && rightStack ? rightStack : null}
          {rightRail}
        </div>
      </div>
    </ShortcutRegistry>
  );
}

/**
 * Full-page multi-session agent workbench container (FUN-122 §2.1.1).
 */
export function AgentWorkbench(props: AgentWorkbenchProps) {
  return (
    <GagI18nProvider locale={props.locale} messages={props.messages}>
      <GagPortalProvider>
        <AgentWorkbenchInner {...props} />
      </GagPortalProvider>
    </GagI18nProvider>
  );
}
