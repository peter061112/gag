import type {
  EffortSelection,
  StreamConnectionHandle,
  StreamConnectRequest,
  StreamTransportConnect,
} from '@gag/ui-core';
import type {
  DagEntryNode,
  FeedbackSubmission,
  SessionListItem,
} from '@gag/ui';

export interface AuthUser {
  username: string;
  displayName?: string;
  role?: string;
  roles?: string[];
}

export type LoginOutcome =
  | { ok: true; user: AuthUser }
  | { ok: false; status: number; disabledInProd: boolean; message: string };

export type AuthCheckOutcome =
  | { authenticated: true; user: AuthUser }
  | { authenticated: false; status: number }
  | { authenticated: null; status: number };

export interface SessionDetailResult {
  ok: true;
  session: SessionListItem;
  nodes: DagEntryNode[];
  headId: string | null;
}

export interface SessionErrorResult {
  ok: false;
  status: number;
  kind: 'conv-missing' | 'conv-failed';
  message: string;
}

export interface ShareSnapshotResult {
  ok: true;
  shareId: string;
  title: string;
  snapshotTime?: string;
  nodes: DagEntryNode[];
  headId: string | null;
}

export interface ShareErrorResult {
  ok: false;
  status: number;
  kind: 'share-missing' | 'share-failed';
  message: string;
}

const AUTH_STORAGE_KEY = 'gag.ui.auth.user.v1';
const CSRF_COOKIE_NAME = 'gag_csrf';

let inMemoryCsrfToken = '';

/**
 * Sets the in-memory CSRF token fallback (e.g. from `POST /v1/auth/login` JSON).
 */
export function setInMemoryCSRFToken(token: string): void {
  inMemoryCsrfToken = token.trim();
}

/**
 * Clears the in-memory CSRF token fallback (e.g. on logout or 401).
 */
export function clearInMemoryCSRFToken(): void {
  inMemoryCsrfToken = '';
}

/**
 * Reads the `gag_csrf` double-submit CSRF token cookie from `document.cookie`
 * (URL-decoded), falling back to the in-memory token captured from login JSON.
 */
export function readCSRFCookie(): string {
  if (typeof document !== 'undefined' && typeof document.cookie === 'string') {
    const parts = document.cookie.split(';');
    for (const part of parts) {
      const trimmed = part.trim();
      if (!trimmed) {
        continue;
      }
      const eqIdx = trimmed.indexOf('=');
      if (eqIdx <= 0) {
        continue;
      }
      const name = trimmed.slice(0, eqIdx).trim();
      if (name === CSRF_COOKIE_NAME) {
        const rawValue = trimmed.slice(eqIdx + 1).trim();
        if (rawValue.length > 0) {
          try {
            return decodeURIComponent(rawValue);
          } catch {
            return rawValue;
          }
        }
      }
    }
  }
  return inMemoryCsrfToken;
}

/**
 * Merges extra headers with `X-CSRF-Token` whenever a non-empty CSRF token is
 * available, ensuring all mutating requests pass server double-submit CSRF checks.
 */
export function csrfHeaders(
  extra?: Record<string, string>,
): Record<string, string> {
  const headers: Record<string, string> = extra ? { ...extra } : {};
  const token = readCSRFCookie();
  if (token) {
    headers['X-CSRF-Token'] = token;
  }
  return headers;
}

/**
 * Reads only non-secret display identity from sessionStorage so page refreshes
 * keep the authenticated badge stable alongside HttpOnly session cookies.
 */
export function readStoredAuthUser(): AuthUser | null {
  if (typeof window === 'undefined') {
    return null;
  }
  try {
    const raw = window.sessionStorage.getItem(AUTH_STORAGE_KEY);
    if (!raw) {
      return null;
    }
    const parsed = JSON.parse(raw) as Partial<AuthUser>;
    if (typeof parsed.username === 'string' && parsed.username.trim().length > 0) {
      const roles = Array.isArray(parsed.roles)
        ? parsed.roles.filter((r): r is string => typeof r === 'string' && r.trim().length > 0)
        : undefined;
      return {
        username: parsed.username,
        displayName:
          typeof parsed.displayName === 'string' ? parsed.displayName : undefined,
        role: typeof parsed.role === 'string' ? parsed.role : roles?.[0],
        roles: roles && roles.length > 0 ? roles : undefined,
      };
    }
  } catch {
    // Ignore storage read/parse errors silently.
  }
  return null;
}

export function writeStoredAuthUser(user: AuthUser): void {
  if (typeof window === 'undefined') {
    return;
  }
  try {
    window.sessionStorage.setItem(
      AUTH_STORAGE_KEY,
      JSON.stringify({
        username: user.username,
        displayName: user.displayName,
        role: user.role,
        roles: user.roles,
      }),
    );
  } catch {
    // Ignore sandboxed storage write errors.
  }
}

export function clearStoredAuthUser(): void {
  if (typeof window === 'undefined') {
    return;
  }
  try {
    window.sessionStorage.removeItem(AUTH_STORAGE_KEY);
  } catch {
    // Ignore storage errors.
  }
}

function extractHeadersRecord(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  return out;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

function nonEmptyString(value: unknown): string | undefined {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed.length > 0) {
      return trimmed;
    }
  }
  return undefined;
}

function extractRolesList(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  const roles = value
    .map((item) => nonEmptyString(item))
    .filter((item): item is string => item !== undefined);
  return roles.length > 0 ? roles : undefined;
}

/**
 * Decodes AuthUser from either live `gag serve` principal payloads
 * (`{ authenticated, principal: { subject, roles } }`) or legacy
 * `{ user: { username, display_name, role } }` / `{ username }` shapes.
 */
function extractAuthUser(
  data: Record<string, unknown> | null,
  fallbackUsername?: string,
): AuthUser | null {
  const principal = asRecord(data?.['principal']);
  const userObj = asRecord(data?.['user']);

  const username =
    nonEmptyString(principal?.['subject']) ??
    nonEmptyString(userObj?.['username']) ??
    nonEmptyString(data?.['username']) ??
    nonEmptyString(fallbackUsername);

  if (!username) {
    return null;
  }

  const displayName =
    nonEmptyString(principal?.['display_name']) ??
    nonEmptyString(userObj?.['display_name']) ??
    nonEmptyString(data?.['display_name']);

  const roles =
    extractRolesList(principal?.['roles']) ??
    extractRolesList(userObj?.['roles']) ??
    extractRolesList(data?.['roles']);

  const role =
    nonEmptyString(userObj?.['role']) ??
    nonEmptyString(data?.['role']) ??
    roles?.[0];

  const user: AuthUser = { username };
  if (displayName) {
    user.displayName = displayName;
  }
  if (role) {
    user.role = role;
  }
  if (roles) {
    user.roles = roles;
  }
  return user;
}

function normalizeSessionItem(raw: unknown): SessionListItem | null {
  const rec = asRecord(raw);
  if (!rec) return null;
  const id = String(rec['id'] ?? rec['session_id'] ?? '').trim();
  if (!id) return null;
  const title =
    typeof rec['title'] === 'string' && rec['title'].trim().length > 0
      ? rec['title']
      : `会话 ${id}`;
  const now = Date.now();
  const updatedRaw = rec['updated_at'] ?? rec['updatedAtMs'];
  const createdRaw = rec['created_at'] ?? rec['createdAtMs'];
  const parseTs = (v: unknown): number => {
    if (typeof v === 'number' && Number.isFinite(v)) return v;
    if (typeof v === 'string') {
      const parsed = Date.parse(v);
      if (!Number.isNaN(parsed)) return parsed;
    }
    return now;
  };
  return {
    id,
    title,
    updatedAtMs: parseTs(updatedRaw),
    createdAtMs: parseTs(createdRaw),
    pinned: Boolean(rec['pinned']),
    starred: Boolean(rec['starred']),
    archived: Boolean(rec['archived']),
    type: typeof rec['type'] === 'string' ? rec['type'] : undefined,
    intent: typeof rec['intent'] === 'string' ? rec['intent'] : undefined,
    project: typeof rec['project'] === 'string' ? rec['project'] : undefined,
    visibility: rec['visibility'] === 'public' ? 'public' : 'private',
    tags: Array.isArray(rec['tags'])
      ? rec['tags'].filter((t): t is string => typeof t === 'string')
      : undefined,
    hasShareLink: Boolean(rec['has_share_link'] ?? rec['hasShareLink']),
  };
}

function normalizeDagNodes(raw: unknown): {
  nodes: DagEntryNode[];
  headId: string | null;
} {
  const rec = asRecord(raw);
  const rawList = Array.isArray(raw)
    ? raw
    : Array.isArray(rec?.['nodes'])
      ? rec['nodes']
      : Array.isArray(rec?.['entries'])
        ? rec['entries']
        : Array.isArray(rec?.['messages'])
          ? rec['messages']
          : [];
  const nodes: DagEntryNode[] = [];
  for (const item of rawList) {
    const r = asRecord(item);
    if (!r) continue;
    const id = String(r['id'] ?? r['entry_id'] ?? '').trim();
    if (!id) continue;
    const rawRole = String(r['role'] ?? 'assistant');
    const role: DagEntryNode['role'] =
      rawRole === 'user' ||
      rawRole === 'assistant' ||
      rawRole === 'system' ||
      rawRole === 'compaction' ||
      rawRole === 'branch_summary'
        ? rawRole
        : 'assistant';
    nodes.push({
      id,
      parentId:
        typeof r['parent_id'] === 'string'
          ? r['parent_id']
          : typeof r['parentId'] === 'string'
            ? r['parentId']
            : null,
      role,
      content: typeof r['content'] === 'string' ? r['content'] : '',
      thinking: typeof r['thinking'] === 'string' ? r['thinking'] : undefined,
      createdAt:
        typeof r['created_at'] === 'string'
          ? r['created_at']
          : typeof r['createdAt'] === 'string'
            ? r['createdAt']
            : undefined,
      surfaceOp:
        r['surface_op'] === 'replace' || r['surfaceOp'] === 'replace'
          ? 'replace'
          : undefined,
      summary: typeof r['summary'] === 'string' ? r['summary'] : undefined,
      usageTokens:
        typeof r['usage_tokens'] === 'number'
          ? r['usage_tokens']
          : typeof r['usageTokens'] === 'number'
            ? r['usageTokens']
            : undefined,
    });
  }
  const headRaw = rec?.['head_entry_id'] ?? rec?.['headId'];
  const headId =
    typeof headRaw === 'string' && headRaw.length > 0
      ? headRaw
      : (nodes[nodes.length - 1]?.id ?? null);
  return { nodes, headId };
}

export async function apiLogin(
  username: string,
  credential: string,
  fetchFn: typeof fetch = fetch,
): Promise<LoginOutcome> {
  try {
    const resp = await fetchFn('/v1/auth/login', {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({ username, password: credential }),
    });

    if (resp.status === 403) {
      return {
        ok: false,
        status: 403,
        disabledInProd: true,
        message: '当前环境已关闭账户密码登录（生产安全策略），请使用统一身份认证方式。',
      };
    }

    if (resp.status === 401) {
      return {
        ok: false,
        status: 401,
        disabledInProd: false,
        message: '用户名或密码错误，请核对后重试。',
      };
    }

    if (resp.status === 429) {
      return {
        ok: false,
        status: 429,
        disabledInProd: false,
        message: '登录尝试过于频繁，请稍后重试。',
      };
    }

    if (!resp.ok) {
      return {
        ok: false,
        status: resp.status,
        disabledInProd: false,
        message: `登录服务返回异常状态 (${resp.status})，请稍后重试。`,
      };
    }

    let user: AuthUser = { username };
    try {
      const data = asRecord(await resp.json());
      const csrfToken = nonEmptyString(data?.['csrf_token']);
      if (csrfToken) {
        setInMemoryCSRFToken(csrfToken);
      }
      const parsedUser = extractAuthUser(data, username);
      if (parsedUser) {
        user = parsedUser;
      }
    } catch {
      // 204 or empty body still succeeds with submitted username.
    }

    writeStoredAuthUser(user);
    return { ok: true, user };
  } catch {
    return {
      ok: false,
      status: 0,
      disabledInProd: false,
      message: '无法连接认证服务，请检查网络或服务状态后重试。',
    };
  }
}

export async function apiLogout(fetchFn: typeof fetch = fetch): Promise<void> {
  try {
    await fetchFn('/v1/auth/logout', {
      method: 'POST',
      credentials: 'include',
      headers: csrfHeaders(),
    });
  } catch {
    // Always clear client session state even if network request fails.
  } finally {
    clearStoredAuthUser();
    clearInMemoryCSRFToken();
  }
}

export async function apiCheckMe(
  fetchFn: typeof fetch = fetch,
): Promise<AuthCheckOutcome> {
  try {
    const resp = await fetchFn('/v1/auth/me', {
      method: 'GET',
      credentials: 'include',
      headers: { Accept: 'application/json' },
    });
    if (resp.status === 401) {
      clearStoredAuthUser();
      clearInMemoryCSRFToken();
      return { authenticated: false, status: 401 };
    }
    if (!resp.ok) {
      return { authenticated: null, status: resp.status };
    }
    const data = asRecord(await resp.json());
    if (data?.['authenticated'] === false) {
      clearStoredAuthUser();
      clearInMemoryCSRFToken();
      return { authenticated: false, status: resp.status };
    }
    const csrfToken = nonEmptyString(data?.['csrf_token']);
    if (csrfToken) {
      setInMemoryCSRFToken(csrfToken);
    }
    const user = extractAuthUser(data);
    if (!user) {
      return { authenticated: null, status: resp.status };
    }
    writeStoredAuthUser(user);
    return { authenticated: true, user };
  } catch {
    return { authenticated: null, status: 0 };
  }
}

export interface SessionListFetchResult {
  sessions: SessionListItem[];
  status: number;
  headers: Record<string, string>;
  backendUnavailable: boolean;
}

export async function apiListSessions(
  fetchFn: typeof fetch = fetch,
): Promise<SessionListFetchResult> {
  try {
    const resp = await fetchFn('/v1/sessions', {
      method: 'GET',
      credentials: 'include',
      headers: { Accept: 'application/json' },
    });
    const headers = extractHeadersRecord(resp.headers);
    if (resp.status === 404 || resp.status === 405 || resp.status === 501) {
      return { sessions: [], status: resp.status, headers, backendUnavailable: true };
    }
    if (!resp.ok) {
      return { sessions: [], status: resp.status, headers, backendUnavailable: false };
    }
    const raw: unknown = await resp.json();
    const rec = asRecord(raw);
    const list = Array.isArray(raw)
      ? raw
      : Array.isArray(rec?.['sessions'])
        ? rec['sessions']
        : Array.isArray(rec?.['items'])
          ? rec['items']
          : [];
    const sessions = list
      .map(normalizeSessionItem)
      .filter((item): item is SessionListItem => item !== null);
    return { sessions, status: resp.status, headers, backendUnavailable: false };
  } catch {
    return { sessions: [], status: 0, headers: {}, backendUnavailable: true };
  }
}

export async function apiCreateSession(
  title?: string,
  fetchFn: typeof fetch = fetch,
): Promise<SessionListItem | null> {
  try {
    const resp = await fetchFn('/v1/sessions', {
      method: 'POST',
      credentials: 'include',
      headers: csrfHeaders({
        'Content-Type': 'application/json',
        Accept: 'application/json',
      }),
      body: JSON.stringify(title ? { title } : {}),
    });
    if (!resp.ok) {
      return null;
    }
    return normalizeSessionItem(await resp.json());
  } catch {
    return null;
  }
}

export async function apiGetSessionDetail(
  sessionId: string,
  fetchFn: typeof fetch = fetch,
): Promise<SessionDetailResult | SessionErrorResult> {
  const encoded = encodeURIComponent(sessionId);
  try {
    const resp = await fetchFn(`/v1/sessions/${encoded}`, {
      method: 'GET',
      credentials: 'include',
      headers: { Accept: 'application/json' },
    });
    if (resp.status === 404) {
      return {
        ok: false,
        status: 404,
        kind: 'conv-missing',
        message: `会话 ${sessionId} 不存在或已被删除`,
      };
    }
    if (!resp.ok) {
      return {
        ok: false,
        status: resp.status,
        kind: 'conv-failed',
        message: `加载会话失败 (HTTP ${resp.status})`,
      };
    }
    const rawDetail: unknown = await resp.json();
    const detailRec = asRecord(rawDetail);
    const session = normalizeSessionItem(detailRec?.['session'] ?? rawDetail) ?? {
      id: sessionId,
      title: `会话 ${sessionId}`,
      createdAtMs: Date.now(),
      updatedAtMs: Date.now(),
    };

    // Attempt loading DAG tree from `/v1/sessions/:id/tree`.
    let nodes: DagEntryNode[] = [];
    let headId: string | null = null;
    try {
      const treeResp = await fetchFn(`/v1/sessions/${encoded}/tree`, {
        method: 'GET',
        credentials: 'include',
        headers: { Accept: 'application/json' },
      });
      if (treeResp.ok) {
        const treeParsed = normalizeDagNodes(await treeResp.json());
        nodes = treeParsed.nodes;
        headId = treeParsed.headId;
      }
    } catch {
      // Keep empty nodes cleanly when tree endpoint is unavailable.
    }

    return { ok: true, session, nodes, headId };
  } catch {
    return {
      ok: false,
      status: 0,
      kind: 'conv-failed',
      message: '网络连接异常，无法获取会话详情',
    };
  }
}

export async function apiGetShareSnapshot(
  shareId: string,
  fetchFn: typeof fetch = fetch,
): Promise<ShareSnapshotResult | ShareErrorResult> {
  const encoded = encodeURIComponent(shareId);
  try {
    const resp = await fetchFn(`/v1/shares/${encoded}`, {
      method: 'GET',
      credentials: 'include',
      headers: { Accept: 'application/json' },
    });
    if (resp.status === 404 || resp.status === 410) {
      return {
        ok: false,
        status: resp.status,
        kind: 'share-missing',
        message: '分享链接不存在或已被撤销',
      };
    }
    if (!resp.ok) {
      return {
        ok: false,
        status: resp.status,
        kind: 'share-failed',
        message: `加载分享快照失败 (HTTP ${resp.status})`,
      };
    }
    const raw: unknown = await resp.json();
    const rec = asRecord(raw);
    const { nodes, headId } = normalizeDagNodes(raw);
    return {
      ok: true,
      shareId,
      title:
        typeof rec?.['title'] === 'string' && rec['title'].trim().length > 0
          ? rec['title']
          : `分享快照 ${shareId}`,
      snapshotTime:
        typeof rec?.['created_at'] === 'string' ? rec['created_at'] : undefined,
      nodes,
      headId,
    };
  } catch {
    return {
      ok: false,
      status: 0,
      kind: 'share-failed',
      message: '网络异常，无法加载分享快照',
    };
  }
}

export async function apiSendTurn(
  sessionId: string,
  input: {
    text: string;
    deliveryMode: 'immediate' | 'steer' | 'follow_up';
    effort?: EffortSelection;
    skillIds?: string[];
  },
  fetchFn: typeof fetch = fetch,
): Promise<{ ok: boolean; status: number }> {
  try {
    const resp = await fetchFn(
      `/v1/sessions/${encodeURIComponent(sessionId)}/turns`,
      {
        method: 'POST',
        credentials: 'include',
        headers: csrfHeaders({
          'Content-Type': 'application/json',
          Accept: 'application/json',
        }),
        body: JSON.stringify({
          text: input.text,
          prompt: input.text,
          delivery_mode: input.deliveryMode,
          effort: input.effort?.effort,
          ultra_concurrent: input.effort?.ultraConcurrent,
          skills: input.skillIds,
        }),
      },
    );
    return { ok: resp.ok, status: resp.status };
  } catch {
    return { ok: false, status: 0 };
  }
}

export async function apiCancelSession(
  sessionId: string,
  subagentId?: string,
  fetchFn: typeof fetch = fetch,
): Promise<void> {
  try {
    await fetchFn(`/v1/sessions/${encodeURIComponent(sessionId)}/cancel`, {
      method: 'POST',
      credentials: 'include',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(subagentId ? { subagent_id: subagentId } : {}),
    });
  } catch {
    // Best-effort cancellation.
  }
}

export async function apiCompactSession(
  sessionId: string,
  focus: string,
  fetchFn: typeof fetch = fetch,
): Promise<void> {
  try {
    await fetchFn(`/v1/sessions/${encodeURIComponent(sessionId)}/compact`, {
      method: 'POST',
      credentials: 'include',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ focus }),
    });
  } catch {
    // Best-effort compaction trigger.
  }
}

export async function apiUpdateSessionMeta(
  sessionId: string,
  patch: { title?: string; pinned?: boolean; starred?: boolean },
  fetchFn: typeof fetch = fetch,
): Promise<void> {
  try {
    await fetchFn(`/v1/sessions/${encodeURIComponent(sessionId)}/meta`, {
      method: 'PUT',
      credentials: 'include',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(patch),
    });
  } catch {
    // Best-effort update.
  }
}

export async function apiArchiveSessions(
  sessionIds: string[],
  archived: boolean,
  fetchFn: typeof fetch = fetch,
): Promise<void> {
  try {
    await fetchFn('/v1/sessions/archive', {
      method: 'POST',
      credentials: 'include',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ session_ids: sessionIds, archived }),
    });
  } catch {
    // Best-effort archive update.
  }
}

export async function apiDeleteSession(
  sessionId: string,
  deleteShare: boolean,
  fetchFn: typeof fetch = fetch,
): Promise<void> {
  try {
    await fetchFn(
      `/v1/sessions/${encodeURIComponent(sessionId)}?delete_share=${deleteShare ? 'true' : 'false'}`,
      {
        method: 'DELETE',
        credentials: 'include',
        headers: csrfHeaders(),
      },
    );
  } catch {
    // Best-effort delete.
  }
}

export async function apiSwitchBranchHead(
  sessionId: string,
  headEntryId: string,
  fetchFn: typeof fetch = fetch,
): Promise<void> {
  try {
    await fetchFn(`/v1/sessions/${encodeURIComponent(sessionId)}/head`, {
      method: 'PUT',
      credentials: 'include',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ head_entry_id: headEntryId }),
    });
  } catch {
    // Best-effort head switch.
  }
}

function mapFeedbackRating(rating: string): 'up' | 'down' | null {
  switch (rating) {
    case 'helpful':
    case 'up':
      return 'up';
    case 'unhelpful':
    case 'down':
      return 'down';
    default:
      return null;
  }
}

export async function apiSubmitFeedback(
  sessionId: string,
  payload: FeedbackSubmission,
  fetchFn: typeof fetch = fetch,
): Promise<void> {
  const mappedRating = mapFeedbackRating(payload.rating);
  if (!mappedRating) {
    return;
  }
  await fetchFn(
    `/v1/sessions/${encodeURIComponent(sessionId)}/messages/${encodeURIComponent(payload.messageId)}/feedback`,
    {
      method: 'POST',
      credentials: 'include',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        rating: mappedRating,
        tags: payload.reasons,
        comment: payload.note,
      }),
    },
  );
}

function mapApprovalDecision(decision: string): string {
  switch (decision) {
    case 'approve':
      return 'allow_once';
    case 'reject':
    case 'revoke':
      return 'deny';
    default:
      return decision;
  }
}

export async function apiResolveApproval(
  sessionId: string,
  requestId: string,
  decision: string,
  itemId?: string,
  fetchFn: typeof fetch = fetch,
): Promise<void> {
  try {
    await fetchFn(
      `/v1/sessions/${encodeURIComponent(sessionId)}/approvals/${encodeURIComponent(requestId)}`,
      {
        method: 'POST',
        credentials: 'include',
        headers: csrfHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          decision: mapApprovalDecision(decision),
          item_id: itemId,
        }),
      },
    );
  } catch {
    // Best-effort approval callback.
  }
}

/**
 * Fetch-based SSE transport for `@gag/ui-core` `createStreamClient`, supporting
 * `Last-Event-ID`, `?after_seq=`, `X-App-Version` header inspection, and strict
 * HTTP 401/403/404 status propagation to the client circuit breaker.
 */
export function createFetchSSETransport(
  fetchFn: typeof fetch = fetch,
): StreamTransportConnect {
  return (req: StreamConnectRequest): StreamConnectionHandle => {
    const controller = new AbortController();
    let closed = false;

    void (async () => {
      try {
        const resp = await fetchFn(req.url, {
          method: 'GET',
          credentials: 'include',
          headers: {
            Accept: 'text/event-stream',
            ...req.headers,
          },
          signal: controller.signal,
        });

        const headers = extractHeadersRecord(resp.headers);
        if (!resp.ok) {
          if (!closed) {
            req.onHttpError(resp.status, resp.statusText, headers);
          }
          return;
        }

        if (!closed) {
          req.onOpen({ headers });
        }

        const body = resp.body;
        if (!body) {
          if (!closed) {
            req.onClose('empty_body');
          }
          return;
        }

        const reader = body.getReader();
        const decoder = new TextDecoder();

        while (!closed) {
          const { done, value } = await reader.read();
          if (done) {
            break;
          }
          if (value) {
            const chunk = decoder.decode(value, { stream: true });
            if (chunk.length > 0 && !closed) {
              req.onRawSSEChunk(chunk);
            }
          }
        }

        if (!closed) {
          req.onClose('eof');
        }
      } catch (err) {
        if (!closed) {
          req.onError(err instanceof Error ? err : new Error(String(err)));
        }
      }
    })();

    return {
      close(): void {
        closed = true;
        controller.abort();
      },
    };
  };
}
