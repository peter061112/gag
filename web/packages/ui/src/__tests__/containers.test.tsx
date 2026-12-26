import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { createDraftHandoffStore, createInitialSessionState } from '@gag/ui-core';
import {
  AgentWorkbench,
  AskContextButton,
  AsyncStateView,
  ConnectionStatusBanner,
  GagI18nProvider,
  GlobalAskBar,
  QuickAssistantDrawer,
  ShortcutRegistry,
  computeReconnectSeconds,
  detectShortcutConflicts,
  matchesShortcut,
  shouldSuppressShortcut,
  translate,
} from '../index.js';

describe('FUN-122 containers, resilience banner, shortcuts, and i18n', () => {
  it('translates zh-CN by default and falls back to zh-CN when en-US key is missing', () => {
    expect(translate('Skip to main conversation')).toBe('跳转到主对话区');
    expect(translate('Skip to main conversation', 'en-US')).toBe(
      'Skip to main conversation',
    );
    // Key present only in zh-CN falls back cleanly to zh-CN
    expect(translate('Manual compact', 'en-US')).toBe('手动触发压缩');
  });

  it('renders AgentWorkbench with skip link, unique role=log, reduced motion, and inert hidden sidebar', () => {
    const html = renderToStaticMarkup(
      <AgentWorkbench
        reducedMotion
        sidebarHidden
        rightStackOpen
        chromeHidden
        sidebar={<div data-test-sidebar="true">sidebar</div>}
        transcript={<div>hello transcript</div>}
        rightStack={<aside data-test-stack="true">stack</aside>}
      />,
    );
    expect(html).toContain('data-skip-to-content="true"');
    expect(html).toContain('href="#gag-main-conversation"');
    expect(html).toContain('data-reduced-motion="true"');
    expect(html).toContain('data-stack-open="true"');
    expect(html).toContain('data-chrome-hidden="true"');
    expect(html).toContain('data-sidebar-hidden="true"');
    expect(html).toContain('inert=""');
    const logMatches = html.match(/role="log"/g) ?? [];
    expect(logMatches.length).toBe(1);
  });

  it('renders all 5 AsyncStateView states explicitly', () => {
    const loadingHtml = renderToStaticMarkup(<AsyncStateView status="loading" />);
    expect(loadingHtml).toContain('data-async-state="loading"');
    expect(loadingHtml).toContain('aria-busy="true"');

    const emptyHtml = renderToStaticMarkup(<AsyncStateView status="empty" />);
    expect(emptyHtml).toContain('data-async-state="empty"');

    const errorHtml = renderToStaticMarkup(
      <AsyncStateView status="error" errorMessage="timeout" onRetry={() => undefined} />,
    );
    expect(errorHtml).toContain('data-async-state="error"');
    expect(errorHtml).toContain('data-retry-action="true"');

    const retryHtml = renderToStaticMarkup(
      <AsyncStateView status="retry" onRetry={() => undefined} />,
    );
    expect(retryHtml).toContain('data-async-state="retry"');

    const dataHtml = renderToStaticMarkup(
      <AsyncStateView status="data">
        <span>ok</span>
      </AsyncStateView>,
    );
    expect(dataHtml).toContain('data-async-state="data"');
    expect(dataHtml).toContain('ok');
  });

  it('renders ConnectionStatusBanner for offline, reconnect countdown, 401 draft-preserving relogin, and X-App-Version drift', () => {
    expect(computeReconnectSeconds(15_000, 10_000)).toBe(5);
    expect(computeReconnectSeconds(9_000, 10_000)).toBe(0);

    const reconnectHtml = renderToStaticMarkup(
      <ConnectionStatusBanner
        connectionStatus="reconnecting"
        nextRetryAtMs={14_000}
        nowMs={10_000}
        onRetryNow={() => undefined}
      />,
    );
    expect(reconnectHtml).toContain('data-banner-kind="reconnecting"');
    expect(reconnectHtml).toContain('4 秒后重试');

    const auth401Html = renderToStaticMarkup(
      <ConnectionStatusBanner
        connectionStatus="circuit_open"
        circuitBreakerStatus={401}
        preservedDraft="unsent draft text"
        showInlineLoginForm
        onRelogin={() => undefined}
      />,
    );
    expect(auth401Html).toContain('data-banner-kind="auth-401"');
    expect(auth401Html).toContain('data-draft-preserved="true"');
    expect(auth401Html).toContain('data-inline-relogin-form="true"');

    const versionHtml = renderToStaticMarkup(
      <ConnectionStatusBanner
        connectionStatus="connected"
        appVersionChanged
        latestAppVersion="v2.4.0"
      />,
    );
    expect(versionHtml).toContain('data-banner-kind="app-version"');
    expect(versionHtml).toContain('v2.4.0');
  });

  it('protects ShortcutRegistry against IME composition and input focus, and detects conflicts', () => {
    expect(
      shouldSuppressShortcut(
        { key: '?', isComposing: true },
        { allowInInput: true },
      ),
    ).toBe(true);
    expect(
      shouldSuppressShortcut(
        { key: '?', keyCode: 229 },
        { allowInInput: true },
      ),
    ).toBe(true);
    expect(
      shouldSuppressShortcut(
        { key: '?', target: { tagName: 'TEXTAREA' } },
        { allowInInput: false },
      ),
    ).toBe(true);
    expect(
      matchesShortcut(
        { key: 'k', metaKey: true, target: { tagName: 'INPUT' } },
        { key: 'k', mod: true, allowInInput: true },
      ),
    ).toBe(true);
    expect(
      matchesShortcut(
        { key: '?', shiftKey: true, target: { tagName: 'DIV' } },
        { key: '?', allowInInput: false },
      ),
    ).toBe(true);

    const conflicts = detectShortcutConflicts([
      { id: 'a', key: 'k', mod: true, descriptionKey: 'Global search', handler: () => undefined },
      { id: 'b', key: 'k', mod: true, descriptionKey: 'Other', handler: () => undefined },
    ]);
    expect(conflicts).toHaveLength(1);
    expect(conflicts[0]?.ids).toEqual(['a', 'b']);

    const helpHtml = renderToStaticMarkup(
      <ShortcutRegistry initialHelpOpen>
        <div />
      </ShortcutRegistry>,
    );
    expect(helpHtml).toContain('data-shortcut-help-dialog="true"');
    expect(helpHtml).toContain('Cmd/Ctrl+K');
  });

  it('renders QuickAssistantDrawer, GlobalAskBar, and AskContextButton cleanly', () => {
    const store = createDraftHandoffStore();
    const snap = {
      connectionStatus: 'connected' as const,
      transport: 'sse' as const,
      retryAttempt: 0,
      retryCount: 0,
      nextRetryAtMs: null,
      circuitBreakerStatus: null,
      appVersion: 'v1',
      latestAppVersion: 'v1',
      appVersionChanged: false,
      unsentDraft: '',
      coalescedDeltaCount: 0,
      coalescedBatchCount: 0,
      rejectedEventCount: 0,
      session: createInitialSessionState('s1'),
    };
    expect(snap.session.sessionId).toBe('s1');

    const drawerHtml = renderToStaticMarkup(
      <GagI18nProvider locale="zh-CN">
        <QuickAssistantDrawer
          open
          context={{ entityType: 'Service', entityId: 'svc-1', summary: 'API Gateway' }}
          onClose={() => undefined}
          transcript={<p>msg</p>}
        />
      </GagI18nProvider>,
    );
    expect(drawerHtml).toContain('data-quick-assistant-drawer="true"');
    expect(drawerHtml).toContain('role="dialog"');
    expect(drawerHtml).toContain('aria-modal="true"');
    expect(drawerHtml).toContain('Service: svc-1');

    const barHtml = renderToStaticMarkup(
      <GlobalAskBar
        draftStore={store}
        handoffOwner="u1"
        onHandoffToWorkbench={() => undefined}
        inlineResult={<div>inline answer</div>}
      />,
    );
    expect(barHtml).toContain('data-global-ask-bar="true"');
    expect(barHtml).toContain('data-handoff-workbench="true"');
    expect(barHtml).toContain('inline answer');

    const btnHtml = renderToStaticMarkup(
      <AskContextButton
        context={{ entityId: 'tk-9', entityType: 'Ticket', presetPrompt: 'Summarize tk-9' }}
        draftStore={store}
        onTrigger={() => undefined}
      />,
    );
    expect(btnHtml).toContain('data-ask-context-button="true"');
    expect(btnHtml).toContain('data-entity-id="tk-9"');
  });
});
