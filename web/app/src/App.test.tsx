import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import {
  createMemoryRouter,
  createStreamClient,
  type UsageUpdatePayload,
} from '@gag/ui-core';
import type { DagEntryNode, DiffFile, FileTreeNode, SessionListItem } from '@gag/ui';
import {
  apiArchiveSessions,
  apiCancelSession,
  apiCheckMe,
  apiCompactSession,
  apiCreateSession,
  apiDeleteSession,
  apiGetSessionDetail,
  apiLogin,
  apiLogout,
  apiResolveApproval,
  apiSendTurn,
  apiSubmitFeedback,
  apiSwitchBranchHead,
  apiUpdateSessionMeta,
  clearInMemoryCSRFToken,
  createFetchSSETransport,
  readCSRFCookie,
} from './api.js';
import {
  App,
  getDocumentTitle,
  parseAppRoute,
  resolveSafeNextPath,
} from './App.js';

const APP_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));

function walkSourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...walkSourceFiles(full));
    } else {
      out.push(full);
    }
  }
  return out;
}

describe('web/app History-API routing, document.title, and safe redirect guard', () => {
  it('computes deterministic non-empty document.title for every route', () => {
    expect(getDocumentTitle(parseAppRoute('/').route)).toBe('工作台 | GAG');
    expect(getDocumentTitle(parseAppRoute('/sessions').route)).toBe('工作台 | GAG');
    expect(getDocumentTitle(parseAppRoute('/sessions/sess-123').route)).toBe(
      'sess-123 · 会话 | GAG',
    );
    expect(getDocumentTitle(parseAppRoute('/share/sh-88').route)).toBe(
      'sh-88 · 分享 | GAG',
    );
    expect(getDocumentTitle(parseAppRoute('/help').route)).toBe(
      '帮助与文档 | GAG',
    );
    expect(getDocumentTitle(parseAppRoute('/login').route)).toBe('登录 | GAG');
    expect(getDocumentTitle(parseAppRoute('/unknown/path').route)).toBe(
      '页面未找到 | GAG',
    );
  });

  it('normalizes root `/` to `/sessions` and strips sensitive query params', () => {
    const rootResolved = parseAppRoute('/');
    expect(rootResolved.route.kind).toBe('sessions');
    expect(rootResolved.canonicalUrl).toBe('/sessions');

    const leaky = parseAppRoute('/sessions/sess-7?token=abc&panel=tasks');
    expect(leaky.route.kind).toBe('session');
    if (leaky.route.kind === 'session') {
      expect(leaky.route.sessionId).toBe('sess-7');
      expect(leaky.route.query['token']).toBeUndefined();
      expect(leaky.route.query['panel']).toBe('tasks');
    }
    expect(leaky.canonicalUrl).toBe('/sessions/sess-7?panel=tasks');
  });

  it('enforces safe `?next=` redirects via urlGuard and rejects open redirects', () => {
    expect(resolveSafeNextPath('/sessions/s-42?panel=tree')).toBe(
      '/sessions/s-42?panel=tree',
    );
    expect(resolveSafeNextPath('/sessions/s-42?token=secret-val&q=hi')).toBe(
      '/sessions/s-42?q=hi',
    );
    expect(resolveSafeNextPath('https://evil.example/phish')).toBe('/sessions');
    expect(resolveSafeNextPath('http://evil.example/phish')).toBe('/sessions');
    expect(resolveSafeNextPath('//evil.example/phish')).toBe('/sessions');
    expect(resolveSafeNextPath('/\\evil.example')).toBe('/sessions');
    expect(resolveSafeNextPath('javascript:alert(1)')).toBe('/sessions');
    expect(resolveSafeNextPath('/../etc/passwd')).toBe('/sessions');
    expect(resolveSafeNextPath('/sessions/%2e%2e/secret')).toBe('/sessions');
    expect(resolveSafeNextPath('/login?next=/sessions')).toBe('/sessions');
    expect(resolveSafeNextPath('')).toBe('/sessions');
  });
});

describe('web/app route rendering (/login, /help, /sessions, /share)', () => {
  it('renders accessible /login form with username/password labels, safe next, and fail-closed 403 alert', () => {
    const router = createMemoryRouter('/login?next=%2Fsessions%2Fsess-99');
    const html = renderToStaticMarkup(<App router={router} disableAutoFetch />);

    expect(html).toContain('data-route-kind="login"');
    expect(html).toContain('data-testid="gag-login-form"');
    expect(html).toContain('for="gag-login-username"');
    expect(html).toContain('用户名');
    expect(html).toContain('id="gag-login-username"');
    expect(html).toContain('name="username"');
    expect(html).toContain('for="gag-login-password"');
    expect(html).toContain('密码');
    expect(html).toContain('id="gag-login-password"');
    expect(html).toContain('name="password"');
    expect(html).toContain('type="password"');
    expect(html).toContain('type="submit"');
    expect(html).toContain('登录');
    expect(html).toContain('/sessions/sess-99');

    // Open redirect attempt falls back to `/sessions`
    const openRedirectRouter = createMemoryRouter(
      '/login?next=https%3A%2F%2Fevil.example',
    );
    const safeHtml = renderToStaticMarkup(
      <App router={openRedirectRouter} disableAutoFetch />,
    );
    expect(safeHtml).not.toContain('evil.example');
    expect(safeHtml).toContain('data-testid="gag-login-next-target">/sessions<');

    // Fail-closed production 403 state disables submit button & shows alert
    const prodHtml = renderToStaticMarkup(
      <App
        router={createMemoryRouter('/login')}
        disableAutoFetch
        fixtures={{ loginDisabledInProd: true }}
      />,
    );
    expect(prodHtml).toContain('data-login-disabled="true"');
    expect(prodHtml).toContain('role="alert"');
  });

  it('renders /help page with /openapi.json, /usage.md links and CLI reference', () => {
    const router = createMemoryRouter('/help');
    const html = renderToStaticMarkup(<App router={router} disableAutoFetch />);

    expect(html).toContain('data-route-kind="help"');
    expect(html).toContain('href="/openapi.json"');
    expect(html).toContain('href="/usage.md"');
    expect(html).toContain('gag serve');
    expect(html).toContain('gag acp');
    expect(html).toContain('gag mcp serve');
  });

  it('renders full workbench with sidebar, composer, usage ring, branch nav, tree, workspace, and terminal', () => {
    const now = 1700000000000;
    const sessions: SessionListItem[] = [
      {
        id: 'sess-1',
        title: '构建验证会话',
        createdAtMs: now - 3600_000,
        updatedAtMs: now,
      },
    ];
    const nodes: DagEntryNode[] = [
      { id: 'n1', parentId: null, role: 'user', content: '检查仓库构建' },
      {
        id: 'n2a',
        parentId: 'n1',
        role: 'assistant',
        thinking: '分析当前构建目标',
        content: '已完成构建检查，未发现阻塞错误。',
      },
      {
        id: 'n2b',
        parentId: 'n1',
        role: 'assistant',
        content: '备用回答分支。',
      },
    ];
    const usage: UsageUpdatePayload = {
      context_breakdown: {
        system_prompt_tokens: 1000,
        tools_schema_tokens: 500,
        history_tokens: 2000,
        tool_outputs_tokens: 500,
        active_turn_tokens: 200,
      },
      used: 4200,
      limit: 128000,
      headroom_tokens: 123800,
      cache_read_tokens: 1500,
      cache_write_tokens: 300,
      cache_hit_ratio: 0.75,
      cache_known: true,
      cost_usd: 0.012,
      cost_known: true,
      estimated: false,
    };
    const fileTree: FileTreeNode[] = [
      {
        path: 'src',
        name: 'src',
        kind: 'dir',
        children: [{ path: 'src/main.go', name: 'main.go', kind: 'file', status: 'M' }],
      },
    ];
    const diffFiles: DiffFile[] = [
      {
        path: 'src/main.go',
        status: 'M',
        hunks: [
          {
            id: 'h1',
            header: '@@ -1,2 +1,2 @@',
            oldStart: 1,
            newStart: 1,
            lines: [
              { kind: 'del', oldLine: 1, text: 'old()' },
              { kind: 'add', newLine: 1, text: 'updated()' },
            ],
          },
        ],
      },
    ];

    const router = createMemoryRouter(
      '/sessions/sess-1?panel=tree,workspace,runs',
    );
    const html = renderToStaticMarkup(
      <App
        router={router}
        disableAutoFetch
        fixtures={{
          user: { username: 'tester', displayName: '测试账号' },
          sessions,
          nodes,
          headId: 'n2a',
          usage,
          fileTree,
          diffFiles,
          terminalChunks: [{ stream: 'stdout', text: 'PASS ok 0.12s\n' }],
        }}
      />,
    );

    expect(html).toContain('class="gag-root gag-workbench"');
    expect(html).toContain('data-sidebar-mode="expanded"');
    expect(html).toContain('data-feature-rail="true"');
    expect(html).toContain('data-floating-card-stack="true"');
    expect(html).toContain('data-usage-ring="true"');
    expect(html).toContain('data-branch-navigator="true"');
    expect(html).toContain('data-session-tree-panel="true"');
    expect(html).toContain('data-workspace-file-tree="true"');
    expect(html).toContain('data-terminal-output-card="true"');
    expect(html).toContain('测试账号');
    expect(html).toContain('退出登录');

    // Workspace diff sub-tab renders CodeDiffView cleanly via URL `?wtab=diff`
    const diffHtml = renderToStaticMarkup(
      <App
        router={createMemoryRouter('/sessions/sess-1?panel=workspace&wtab=diff')}
        disableAutoFetch
        fixtures={{ sessions, nodes, headId: 'n2a', diffFiles }}
      />,
    );
    expect(diffHtml).toContain('data-code-diff-view="true"');
    expect(diffHtml).toContain('src/main.go');
  });

  it('handles apiLogin (200/401/403 fail-closed), apiLogout, apiCheckMe, and SSE 401 circuit breaker', async () => {
    const okFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({ user: { username: 'qa-bot', display_name: '测试员' } }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    const okRes = await apiLogin('qa-bot', 'sample-pass', okFetch);
    expect(okRes.ok).toBe(true);
    if (okRes.ok) {
      expect(okRes.user.username).toBe('qa-bot');
      expect(okRes.user.displayName).toBe('测试员');
    }

    const forbiddenFetch: typeof fetch = async () =>
      new Response(JSON.stringify({ error: 'disabled' }), { status: 403 });
    const prodRes = await apiLogin('qa-bot', 'sample-pass', forbiddenFetch);
    expect(prodRes.ok).toBe(false);
    if (!prodRes.ok) {
      expect(prodRes.status).toBe(403);
      expect(prodRes.disabledInProd).toBe(true);
    }

    const unauthFetch: typeof fetch = async () =>
      new Response('', { status: 401 });
    const badRes = await apiLogin('qa-bot', 'wrong-pass', unauthFetch);
    expect(badRes.ok).toBe(false);
    if (!badRes.ok) {
      expect(badRes.status).toBe(401);
      expect(badRes.disabledInProd).toBe(false);
    }

    const meRes = await apiCheckMe(unauthFetch);
    expect(meRes.authenticated).toBe(false);

    let logoutCalled = false;
    await apiLogout(async (url) => {
      logoutCalled = String(url) === '/v1/auth/logout';
      return new Response('', { status: 204 });
    });
    expect(logoutCalled).toBe(true);

    // SSE transport propagates HTTP 401 + X-App-Version into StreamClient circuit breaker
    let expiredCalled = false;
    const client = createStreamClient({
      url: '/v1/sessions/sess-1/events',
      sessionId: 'sess-1',
      connect: createFetchSSETransport(async () => {
        return new Response('', {
          status: 401,
          headers: { 'X-App-Version': '0.2.0' },
        });
      }),
      initialDraft: 'keep my draft',
      onAuthExpired: (info) => {
        expiredCalled = info.status === 401 && info.preservedDraft === 'keep my draft';
      },
    });
    client.connect();
    await new Promise((r) => setTimeout(r, 20));
    const snap = client.getSnapshot();
    expect(snap.connectionStatus).toBe('circuit_open');
    expect(snap.circuitBreakerStatus).toBe(401);
    expect(snap.retryCount).toBe(0);
    expect(snap.appVersion).toBe('0.2.0');
    expect(expiredCalled).toBe(true);
    client.disconnect();
  });

  it('attaches X-CSRF-Token on all mutating calls (cookie + login fallback) and decodes /v1/auth/me principal shapes', async () => {
    clearInMemoryCSRFToken();

    // 1. Live gag serve /v1/auth/login returns { authenticated, principal: { subject, roles }, csrf_token }
    const loginPrincipalFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          authenticated: true,
          principal: { subject: 'alice', roles: ['admin', 'user'] },
          csrf_token: 'csrf_from_login_json',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    const loginRes = await apiLogin('alice', 'sample-pass', loginPrincipalFetch);
    expect(loginRes.ok).toBe(true);
    if (loginRes.ok) {
      expect(loginRes.user.username).toBe('alice');
      expect(loginRes.user.role).toBe('admin');
      expect(loginRes.user.roles).toEqual(['admin', 'user']);
    }
    expect(readCSRFCookie()).toBe('csrf_from_login_json');

    // 2. apiCheckMe decodes live gag serve { authenticated: true, principal: { subject: "alice" } }
    const mePrincipalRes = await apiCheckMe(async () =>
      new Response(
        JSON.stringify({
          authenticated: true,
          principal: { subject: 'alice', roles: ['operator'] },
          owner_id: 'default:alice',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );
    expect(mePrincipalRes).toEqual({
      authenticated: true,
      user: { username: 'alice', role: 'operator', roles: ['operator'] },
    });

    const meMinimalPrincipalRes = await apiCheckMe(async () =>
      new Response(
        JSON.stringify({
          authenticated: true,
          principal: { subject: 'alice' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );
    expect(meMinimalPrincipalRes).toEqual({
      authenticated: true,
      user: { username: 'alice' },
    });

    const meLegacyUserRes = await apiCheckMe(async () =>
      new Response(
        JSON.stringify({ user: { username: 'bob', display_name: 'Bob', role: 'viewer' } }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );
    expect(meLegacyUserRes).toEqual({
      authenticated: true,
      user: { username: 'bob', displayName: 'Bob', role: 'viewer' },
    });

    const meFlatUserRes = await apiCheckMe(async () =>
      new Response(JSON.stringify({ username: 'carol' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
    expect(meFlatUserRes).toEqual({
      authenticated: true,
      user: { username: 'carol' },
    });

    // 3. Every mutating API call attaches X-CSRF-Token from in-memory fallback
    const recorded: Array<{ url: string; method: string; csrf?: string }> = [];
    const captureFetch: typeof fetch = async (input, init) => {
      const hdrs = new Headers(init?.headers);
      recorded.push({
        url: String(input),
        method: init?.method ?? 'GET',
        csrf: hdrs.get('X-CSRF-Token') ?? undefined,
      });
      return new Response(JSON.stringify({ id: 'sess-new', title: 'Created' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const created = await apiCreateSession('Created', captureFetch);
    expect(created?.id).toBe('sess-new');
    await apiSendTurn('sess-new', { text: 'hello', deliveryMode: 'immediate' }, captureFetch);
    await apiCancelSession('sess-new', undefined, captureFetch);
    await apiCompactSession('sess-new', 'trim', captureFetch);
    await apiUpdateSessionMeta('sess-new', { title: 'Renamed' }, captureFetch);
    await apiArchiveSessions(['sess-new'], true, captureFetch);
    await apiDeleteSession('sess-new', false, captureFetch);
    await apiSwitchBranchHead('sess-new', 'entry-2', captureFetch);
    await apiSubmitFeedback('sess-new', { messageId: 'm1', rating: 'helpful', reasons: [] }, captureFetch);
    await apiResolveApproval('sess-new', 'req-1', 'approve', undefined, captureFetch);
    await apiLogout(captureFetch);

    expect(recorded).toHaveLength(11);
    for (const call of recorded) {
      expect(call.csrf, `Missing X-CSRF-Token on ${call.method} ${call.url}`).toBe(
        'csrf_from_login_json',
      );
    }
    // Logout clears in-memory fallback token
    expect(readCSRFCookie()).toBe('');

    // 4. document.cookie takes precedence and URL-decodes gag_csrf
    const origDocument = (globalThis as { document?: unknown }).document;
    try {
      (globalThis as { document?: { cookie: string } }).document = {
        cookie: 'other=1; gag_csrf=csrf_cookie%2Btoken%3D1; foo=bar',
      };
      expect(readCSRFCookie()).toBe('csrf_cookie+token=1');

      let cookieCsrfHeader: string | null = null;
      await apiCreateSession('Cookie Session', async (_url, init) => {
        cookieCsrfHeader = new Headers(init?.headers).get('X-CSRF-Token');
        return new Response(JSON.stringify({ id: 'sess-cookie', title: 'Cookie Session' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      });
      expect(cookieCsrfHeader).toBe('csrf_cookie+token=1');

      let logoutCookieCsrf: string | null = null;
      await apiLogout(async (_url, init) => {
        logoutCookieCsrf = new Headers(init?.headers).get('X-CSRF-Token');
        return new Response('', { status: 204 });
      });
      expect(logoutCookieCsrf).toBe('csrf_cookie+token=1');
    } finally {
      if (origDocument === undefined) {
        delete (globalThis as { document?: unknown }).document;
      } else {
        (globalThis as { document?: unknown }).document = origDocument;
      }
      clearInMemoryCSRFToken();
    }
  });

  it('aligns apiSendTurn, apiResolveApproval, apiSubmitFeedback, and apiGetSessionDetail payloads with gag serve', async () => {
    const bodies: Record<string, Record<string, unknown>> = {};
    const captureFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (init?.body) {
        bodies[url] = JSON.parse(String(init.body)) as Record<string, unknown>;
      }
      if (url === '/v1/sessions/sess-detail') {
        return new Response(
          JSON.stringify({
            session: {
              id: 'sess-detail',
              title: 'Server Wrapped Title',
              created_at: '2026-12-25T00:00:00Z',
              updated_at: '2026-12-25T00:00:00Z',
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === '/v1/sessions/sess-detail/tree') {
        return new Response(JSON.stringify({ nodes: [], head_entry_id: null }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const detail = await apiGetSessionDetail('sess-detail', captureFetch);
    expect(detail.ok).toBe(true);
    if (detail.ok) {
      expect(detail.session.id).toBe('sess-detail');
      expect(detail.session.title).toBe('Server Wrapped Title');
    }

    await apiSendTurn('sess-detail', { text: 'hello server', deliveryMode: 'steer' }, captureFetch);
    expect(bodies['/v1/sessions/sess-detail/turns']?.['text']).toBe('hello server');
    expect(bodies['/v1/sessions/sess-detail/turns']?.['prompt']).toBe('hello server');

    await apiResolveApproval('sess-detail', 'req-1', 'approve', undefined, captureFetch);
    expect(bodies['/v1/sessions/sess-detail/approvals/req-1']?.['decision']).toBe('allow_once');
    await apiResolveApproval('sess-detail', 'req-2', 'reject', undefined, captureFetch);
    expect(bodies['/v1/sessions/sess-detail/approvals/req-2']?.['decision']).toBe('deny');
    await apiResolveApproval('sess-detail', 'req-3', 'revoke', undefined, captureFetch);
    expect(bodies['/v1/sessions/sess-detail/approvals/req-3']?.['decision']).toBe('deny');

    await apiSubmitFeedback(
      'sess-detail',
      { messageId: 'm1', rating: 'helpful', reasons: ['accurate'], note: 'great' },
      captureFetch,
    );
    expect(bodies['/v1/sessions/sess-detail/messages/m1/feedback']).toEqual({
      rating: 'up',
      tags: ['accurate'],
      comment: 'great',
    });
    await apiSubmitFeedback(
      'sess-detail',
      { messageId: 'm2', rating: 'unhelpful', reasons: ['slow'], note: 'too slow' },
      captureFetch,
    );
    expect(bodies['/v1/sessions/sess-detail/messages/m2/feedback']).toEqual({
      rating: 'down',
      tags: ['slow'],
      comment: 'too slow',
    });
    // rating='none' does not POST invalid rating to server
    await apiSubmitFeedback(
      'sess-detail',
      { messageId: 'm3', rating: 'none', reasons: [] },
      captureFetch,
    );
    expect(bodies['/v1/sessions/sess-detail/messages/m3/feedback']).toBeUndefined();
  });

  it('renders /share/:shareId read-only banner and deep-link errors', () => {
    const shareHtml = renderToStaticMarkup(
      <App
        router={createMemoryRouter('/share/sh-99')}
        disableAutoFetch
        fixtures={{
          shareTitle: '架构评审快照',
          nodes: [{ id: 's1', parentId: null, role: 'assistant', content: '共享只读内容' }],
          headId: 's1',
        }}
      />,
    );
    expect(shareHtml).toContain('data-readonly-share-banner="true"');
    expect(shareHtml).toContain('架构评审快照');

    const errorHtml = renderToStaticMarkup(
      <App
        router={createMemoryRouter('/sessions/missing-id')}
        disableAutoFetch
        fixtures={{ deepLinkError: 'conv-missing' }}
      />,
    );
    expect(errorHtml).toContain('data-deeplink-error="conv-missing"');
    expect(errorHtml).toContain('role="alert"');
  });
});

describe('web/app Light-Only, favicon, and zero-leak static gates', () => {
  it('enforces Light-Only index.html, valid SVG favicon viewBox, and zero dark mode / emojis', () => {
    const indexHtml = readFileSync(resolve(APP_ROOT, 'index.html'), 'utf8');
    expect(indexHtml).toContain('<meta name="color-scheme" content="light">');
    expect(indexHtml).toContain(
      '<link rel="icon" type="image/svg+xml" href="/favicon.svg">',
    );
    expect(indexHtml).toContain('<title>工作台 | GAG</title>');

    const faviconSvg = readFileSync(
      resolve(APP_ROOT, 'public/favicon.svg'),
      'utf8',
    );
    expect(faviconSvg).toContain('viewBox="0 0 32 32"');

    const appCss = readFileSync(
      resolve(APP_ROOT, 'src/styles/app.css'),
      'utf8',
    );
    expect(appCss).toContain('color-scheme: light;');
    expect(appCss).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
    expect(appCss).not.toMatch(/@media\b/i);

    const darkRe = new RegExp('prefers-color-scheme\\s*:\\s*dark', 'i');
    const emojiRe = /\p{Extended_Pictographic}/u;
    const files = walkSourceFiles(resolve(APP_ROOT, 'src')).filter(
      (f) => !f.endsWith('.test.ts') && !f.endsWith('.test.tsx'),
    );
    for (const file of files) {
      const content = readFileSync(file, 'utf8');
      expect(darkRe.test(content), `dark mode query found in ${file}`).toBe(false);
      expect(emojiRe.test(content), `emoji found in ${file}`).toBe(false);
      expect(content, `dangerouslySetInnerHTML found in ${file}`).not.toContain(
        'dangerouslySetInnerHTML',
      );
    }

    // IG-3 BUG #6: SSE stream endpoint must be /v1/sessions/:id/events (never /stream)
    const appTsx = readFileSync(resolve(APP_ROOT, 'src/App.tsx'), 'utf8');
    expect(appTsx).toContain('/v1/sessions/${encodeURIComponent(sid)}/events');
    expect(appTsx).not.toContain('/v1/sessions/${encodeURIComponent(sid)}/stream');
  });
});
