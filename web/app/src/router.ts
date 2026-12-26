import {
  createMemoryRouter,
  parseUrlState,
  serializeUrlState,
  validateUrl,
  type RouterAdapter,
} from '@gag/ui-core';

export type AppRoute =
  | { kind: 'sessions'; query: Record<string, string>; hash?: string }
  | {
      kind: 'session';
      sessionId: string;
      query: Record<string, string>;
      hash?: string;
    }
  | {
      kind: 'share';
      shareId: string;
      query: Record<string, string>;
      hash?: string;
    }
  | {
      kind: 'login';
      next: string;
      query: Record<string, string>;
      hash?: string;
    }
  | { kind: 'help'; query: Record<string, string>; hash?: string }
  | { kind: 'not-found'; path: string };

export interface ResolvedAppRoute {
  route: AppRoute;
  canonicalUrl: string | null;
}

const DEFAULT_POST_LOGIN_PATH = '/sessions';

/**
 * Validates and sanitizes a `?next=` redirect target through `@gag/ui-core`'s
 * `urlGuard` so open redirects, dangerous schemes, protocol-relative URLs,
 * path traversals, login loops, and sensitive query keys are strictly blocked.
 */
export function resolveSafeNextPath(rawNext?: string | null): string {
  if (!rawNext) {
    return DEFAULT_POST_LOGIN_PATH;
  }
  const trimmed = rawNext.trim();
  if (
    trimmed.length === 0 ||
    !trimmed.startsWith('/') ||
    trimmed.startsWith('//') ||
    trimmed.startsWith('/\\') ||
    trimmed.includes('\\')
  ) {
    return DEFAULT_POST_LOGIN_PATH;
  }

  // Enforce relative-only via urlGuard (empty allowedHosts rejects all absolute origins).
  const check = validateUrl(trimmed, {
    allowRelative: true,
    allowHttp: false,
    allowedHosts: [],
  });
  if (!check.ok) {
    return DEFAULT_POST_LOGIN_PATH;
  }

  const safe = check.sanitizedUrl;
  if (!safe.startsWith('/') || safe.startsWith('//') || safe.includes('://')) {
    return DEFAULT_POST_LOGIN_PATH;
  }

  // Avoid redirect loops back to /login.
  const pathOnly = safe.split(/[?#]/, 1)[0] ?? '';
  if (pathOnly === '/login' || pathOnly.startsWith('/login/')) {
    return DEFAULT_POST_LOGIN_PATH;
  }

  return safe;
}

function cleanQueryForNonLogin(
  query: Readonly<Record<string, string>>,
): Record<string, string> {
  const next: Record<string, string> = {};
  for (const [k, v] of Object.entries(query)) {
    if (k === 'view') {
      continue;
    }
    next[k] = v;
  }
  return next;
}

/**
 * Parses a URL into the canonical 4-segment History-API application route
 * (`/` -> `/sessions`, `/sessions/:id`, `/share/:shareId`, `/login`, `/help`).
 */
export function parseAppRoute(rawUrl: string): ResolvedAppRoute {
  const parsed = parseUrlState(rawUrl);
  const page = parsed.page;
  const segment2 = parsed.component;
  const segment3 = parsed.id;

  // Normalize legacy `?view=help` or `?view=login` query forms into path routes.
  const legacyView = parsed.query['view'];
  if (!page && legacyView === 'help') {
    const query = cleanQueryForNonLogin(parsed.query);
    const canonical = serializeUrlState({
      page: 'help',
      query,
      hash: parsed.hash,
    });
    return {
      route: { kind: 'help', query, hash: parsed.hash },
      canonicalUrl: canonical,
    };
  }
  if (!page && legacyView === 'login') {
    const safeNext = resolveSafeNextPath(parsed.query['next']);
    const query: Record<string, string> =
      safeNext !== DEFAULT_POST_LOGIN_PATH ? { next: safeNext } : {};
    const canonical = serializeUrlState({
      page: 'login',
      query,
      hash: parsed.hash,
    });
    return {
      route: { kind: 'login', next: safeNext, query, hash: parsed.hash },
      canonicalUrl: canonical,
    };
  }

  // Root `/` normalizes cleanly to `/sessions`.
  if (!page) {
    const query = cleanQueryForNonLogin(parsed.query);
    const canonical = serializeUrlState({
      page: 'sessions',
      query,
      hash: parsed.hash,
    });
    return {
      route: { kind: 'sessions', query, hash: parsed.hash },
      canonicalUrl: canonical,
    };
  }

  if (page === 'sessions') {
    const query = cleanQueryForNonLogin(parsed.query);
    // Support both `/sessions/:id` and 3-segment `/sessions/c/:id`.
    const sessionId =
      segment2 === 'c' && segment3 ? segment3 : segment2;
    if (sessionId) {
      const canonical = serializeUrlState({
        page: 'sessions',
        component: sessionId,
        query,
        hash: parsed.hash,
      });
      return {
        route: {
          kind: 'session',
          sessionId,
          query,
          hash: parsed.hash,
        },
        canonicalUrl: canonical !== rawUrl ? canonical : null,
      };
    }

    const canonical = serializeUrlState({
      page: 'sessions',
      query,
      hash: parsed.hash,
    });
    return {
      route: { kind: 'sessions', query, hash: parsed.hash },
      canonicalUrl: canonical !== rawUrl ? canonical : null,
    };
  }

  if (page === 'share') {
    const query = cleanQueryForNonLogin(parsed.query);
    const shareId = segment2 === 's' && segment3 ? segment3 : segment2;
    if (shareId) {
      const canonical = serializeUrlState({
        page: 'share',
        component: shareId,
        query,
        hash: parsed.hash,
      });
      return {
        route: {
          kind: 'share',
          shareId,
          query,
          hash: parsed.hash,
        },
        canonicalUrl: canonical !== rawUrl ? canonical : null,
      };
    }
    return { route: { kind: 'not-found', path: rawUrl }, canonicalUrl: null };
  }

  if (page === 'login') {
    const safeNext = resolveSafeNextPath(parsed.query['next']);
    const query: Record<string, string> =
      safeNext !== DEFAULT_POST_LOGIN_PATH ? { next: safeNext } : {};
    const canonical = serializeUrlState({
      page: 'login',
      query,
      hash: parsed.hash,
    });
    return {
      route: { kind: 'login', next: safeNext, query, hash: parsed.hash },
      canonicalUrl: canonical !== rawUrl ? canonical : null,
    };
  }

  if (page === 'help') {
    const query = cleanQueryForNonLogin(parsed.query);
    const canonical = serializeUrlState({
      page: 'help',
      query,
      hash: parsed.hash,
    });
    return {
      route: { kind: 'help', query, hash: parsed.hash },
      canonicalUrl: canonical !== rawUrl ? canonical : null,
    };
  }

  return { route: { kind: 'not-found', path: rawUrl }, canonicalUrl: null };
}

/**
 * Deterministic non-empty `document.title` for every route (dev-web contract).
 */
export function getDocumentTitle(route: AppRoute): string {
  switch (route.kind) {
    case 'session':
      return `${route.sessionId} · 会话 | GAG`;
    case 'share':
      return `${route.shareId} · 分享 | GAG`;
    case 'sessions':
      return '工作台 | GAG';
    case 'help':
      return '帮助与文档 | GAG';
    case 'login':
      return '登录 | GAG';
    case 'not-found':
      return '页面未找到 | GAG';
  }
}

export function buildSessionHref(
  sessionId?: string | null,
  query: Record<string, string> = {},
  hash?: string,
): string {
  return serializeUrlState({
    page: 'sessions',
    component: sessionId || undefined,
    query,
    hash,
  });
}

export function buildShareHref(shareId: string): string {
  return serializeUrlState({
    page: 'share',
    component: shareId,
    query: {},
  });
}

export function buildLoginHref(nextUrl?: string): string {
  const safeNext = resolveSafeNextPath(nextUrl);
  return serializeUrlState({
    page: 'login',
    query: safeNext !== DEFAULT_POST_LOGIN_PATH ? { next: safeNext } : {},
  });
}

export function buildHelpHref(): string {
  return serializeUrlState({
    page: 'help',
    query: {},
  });
}

/**
 * Browser History-API router adapter with pure-Node SSR fallback.
 */
export function createBrowserRouter(initialUrl = '/sessions'): RouterAdapter {
  if (typeof window === 'undefined' || typeof window.history === 'undefined') {
    return createMemoryRouter(initialUrl);
  }

  const listeners = new Set<(url: string) => void>();

  const readCurrentUrl = (): string =>
    `${window.location.pathname}${window.location.search}${window.location.hash}`;

  const notify = (): void => {
    const current = readCurrentUrl();
    for (const listener of listeners) {
      listener(current);
    }
  };

  const handlePopState = (): void => {
    notify();
  };

  let attached = false;

  return {
    getCurrentUrl(): string {
      return readCurrentUrl();
    },
    push(url: string): void {
      if (url !== readCurrentUrl()) {
        window.history.pushState(null, '', url);
      }
      notify();
    },
    replace(url: string): void {
      if (url !== readCurrentUrl()) {
        window.history.replaceState(null, '', url);
      }
      notify();
    },
    subscribe(listener: (url: string) => void): () => void {
      listeners.add(listener);
      if (!attached) {
        window.addEventListener('popstate', handlePopState);
        attached = true;
      }
      return () => {
        listeners.delete(listener);
        if (listeners.size === 0 && attached) {
          window.removeEventListener('popstate', handlePopState);
          attached = false;
        }
      };
    },
  };
}
