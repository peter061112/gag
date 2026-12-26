/**
 * 4-segment URL state serializer/parser (`/<page>/<component>/<id>?query#hash`)
 * with multi-instance `prefix` isolation, `preserveParams`, strict `range` vs
 * `from`/`to` mutual exclusion, default omission, sensitive parameter stripping,
 * and pluggable RouterAdapter interface.
 *
 * Zero DOM dependencies.
 */

import {
  hasNullByte,
  hasPathTraversal,
  isSensitiveQueryKey,
  stripSensitiveQueryParams,
} from './urlGuard.js';

export const TIME_RANGE_PRESETS = ['1h', '6h', '24h', '7d', '30d'] as const;
export type TimeRangePreset = (typeof TIME_RANGE_PRESETS)[number];

const TIME_RANGE_SET: ReadonlySet<string> = new Set<string>(TIME_RANGE_PRESETS);

export interface TimeFilter {
  range?: TimeRangePreset;
  from?: number;
  to?: number;
}

export interface UrlState {
  page?: string;
  component?: string;
  id?: string;
  hash?: string;
  query: Record<string, string>;
  range?: TimeRangePreset;
  from?: number;
  to?: number;
}

export interface UrlStateOptions {
  /** Optional base mount prefix such as '/assistant'. */
  mountPrefix?: string;
  /** Optional namespace prefix for multi-instance hosts (e.g. 'left_'). */
  prefix?: string;
  /** Default query values omitted from serialized URLs. */
  defaults?: Readonly<Record<string, string>>;
  /** Default time range preset omitted from serialized URLs. */
  defaultRange?: TimeRangePreset;
  /** Default page segment omitted when no component/id follow. */
  defaultPage?: string;
  /**
   * Controls which unrelated existing query params are preserved during serialization:
   * - `true`: preserve all non-owned, non-sensitive params (default when `baseQuery` is provided)
   * - `readonly string[]`: preserve only the named params (if non-sensitive)
   * - `false`: do not preserve unrelated params
   */
  preserveParams?: boolean | readonly string[];
  /** Explicit list of unprefixed query keys owned by this instance. */
  managedKeys?: readonly string[];
  /** Existing query string used as baseline when preserving host/sibling params. */
  baseQuery?: string;
  /** Additional sensitive query parameter keys to always strip. */
  extraSensitiveKeys?: readonly string[];
}

export interface RouterAdapter {
  getCurrentUrl(): string;
  push(url: string): void;
  replace(url: string): void;
  subscribe(listener: (url: string) => void): () => void;
}

export interface MemoryRouter extends RouterAdapter {
  getHistory(): readonly string[];
}

export function isTimeRangePreset(value: unknown): value is TimeRangePreset {
  return typeof value === 'string' && TIME_RANGE_SET.has(value);
}

function parsePositiveEpochSeconds(raw: unknown): number | null {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw <= 0) {
      return null;
    }
    return raw;
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!/^\d+$/.test(trimmed)) {
      return null;
    }
    const parsed = Number(trimmed);
    return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
  }
  return null;
}

export function isValidTimeBounds(from: number, to: number): boolean {
  return (
    Number.isSafeInteger(from) &&
    Number.isSafeInteger(to) &&
    from > 0 &&
    to > 0 &&
    from < to
  );
}

/**
 * Enforces strict mutual exclusion between custom `(from, to)` bounds and
 * preset `range`. Valid `(from, to)` always wins over `range`; partial or
 * invalid bounds fall back to valid `range` or empty `{}`.
 */
export function normalizeTimeFilter(input: {
  range?: unknown;
  from?: unknown;
  to?: unknown;
}): TimeFilter {
  const from = parsePositiveEpochSeconds(input.from);
  const to = parsePositiveEpochSeconds(input.to);
  if (from !== null && to !== null && isValidTimeBounds(from, to)) {
    return { from, to };
  }
  if (isTimeRangePreset(input.range)) {
    return { range: input.range };
  }
  return {};
}

function normalizeMountPrefix(mountPrefix?: string): string {
  if (!mountPrefix) {
    return '';
  }
  const trimmed = mountPrefix.trim();
  if (trimmed === '' || trimmed === '/') {
    return '';
  }
  const withLead = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
  return withLead.replace(/\/+$/, '');
}

function decodeSegment(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

function isSafePathSegment(segment: string): boolean {
  return (
    segment.length > 0 &&
    segment !== '.' &&
    segment !== '..' &&
    !segment.includes('/') &&
    !segment.includes('\\') &&
    !hasNullByte(segment) &&
    !hasPathTraversal(segment)
  );
}

function parseQueryEntries(search: string): Array<[string, string]> {
  const raw = search.startsWith('?') ? search.slice(1) : search;
  if (raw.length === 0) {
    return [];
  }
  const entries: Array<[string, string]> = [];
  for (const part of raw.split('&')) {
    if (part.length === 0) {
      continue;
    }
    const eqIdx = part.indexOf('=');
    const rawKey = eqIdx >= 0 ? part.slice(0, eqIdx) : part;
    const rawVal = eqIdx >= 0 ? part.slice(eqIdx + 1) : '';
    const key = decodeSegment(rawKey.replace(/\+/g, ' '));
    const value = decodeSegment(rawVal.replace(/\+/g, ' '));
    entries.push([key, value]);
  }
  return entries;
}

function splitUrlParts(rawUrl: string): {
  pathname: string;
  search: string;
  hash: string;
} {
  let rest = rawUrl.trim();
  // Strip scheme+host if a full http(s) URL was passed.
  const schemeIdx = rest.indexOf('://');
  if (schemeIdx >= 0) {
    const slashIdx = rest.indexOf('/', schemeIdx + 3);
    rest = slashIdx >= 0 ? rest.slice(slashIdx) : '/';
  }

  let hash = '';
  const hashIdx = rest.indexOf('#');
  if (hashIdx >= 0) {
    hash = rest.slice(hashIdx + 1);
    rest = rest.slice(0, hashIdx);
  }

  let search = '';
  const qIdx = rest.indexOf('?');
  if (qIdx >= 0) {
    search = rest.slice(qIdx + 1);
    rest = rest.slice(0, qIdx);
  }

  return { pathname: rest, search, hash };
}

function sanitizeHash(
  rawHash: string,
  extraSensitiveKeys?: readonly string[],
): string | undefined {
  const trimmed = rawHash.startsWith('#') ? rawHash.slice(1) : rawHash;
  if (trimmed.length === 0 || hasNullByte(trimmed)) {
    return undefined;
  }
  if (trimmed.includes('=')) {
    const cleaned = stripSensitiveQueryParams(trimmed, extraSensitiveKeys);
    const body = cleaned.search.startsWith('?') ? cleaned.search.slice(1) : '';
    return body.length > 0 ? body : undefined;
  }
  return trimmed;
}

export function parseUrlState(
  rawUrl: string,
  options: UrlStateOptions = {},
): UrlState {
  const prefix = options.prefix ?? '';
  const mountPrefix = normalizeMountPrefix(options.mountPrefix);
  const managedSet = options.managedKeys ? new Set(options.managedKeys) : null;
  const { pathname, search, hash } = splitUrlParts(rawUrl);

  let relPath = pathname;
  if (mountPrefix.length > 0) {
    if (relPath === mountPrefix) {
      relPath = '/';
    } else if (relPath.startsWith(`${mountPrefix}/`)) {
      relPath = relPath.slice(mountPrefix.length);
    }
  }

  const rawSegments = relPath.split('/').filter((seg) => seg.length > 0);
  const safeSegments: string[] = [];
  for (const rawSeg of rawSegments) {
    const decoded = decodeSegment(rawSeg);
    if (!isSafePathSegment(decoded)) {
      break;
    }
    safeSegments.push(decoded);
    if (safeSegments.length === 3) {
      break;
    }
  }

  const page = safeSegments[0] ?? options.defaultPage;
  const component = safeSegments[1];
  const id = safeSegments[2];

  const query: Record<string, string> = {};
  if (options.defaults) {
    for (const [key, val] of Object.entries(options.defaults)) {
      query[key] = val;
    }
  }

  const timeRangeKey = `${prefix}range`;
  const timeFromKey = `${prefix}from`;
  const timeToKey = `${prefix}to`;
  let rawRange: string | undefined;
  let rawFrom: string | undefined;
  let rawTo: string | undefined;

  for (const [fullKey, value] of parseQueryEntries(search)) {
    if (isSensitiveQueryKey(fullKey, options.extraSensitiveKeys)) {
      continue;
    }
    if (fullKey === timeRangeKey) {
      rawRange = value;
      continue;
    }
    if (fullKey === timeFromKey) {
      rawFrom = value;
      continue;
    }
    if (fullKey === timeToKey) {
      rawTo = value;
      continue;
    }
    if (prefix.length > 0) {
      if (!fullKey.startsWith(prefix)) {
        continue;
      }
      const localKey = fullKey.slice(prefix.length);
      if (localKey.length === 0) {
        continue;
      }
      if (managedSet && !managedSet.has(localKey)) {
        continue;
      }
      query[localKey] = value;
    } else {
      if (managedSet && !managedSet.has(fullKey)) {
        continue;
      }
      query[fullKey] = value;
    }
  }

  const time = normalizeTimeFilter({
    range: rawRange ?? options.defaultRange,
    from: rawFrom,
    to: rawTo,
  });

  const cleanHash = sanitizeHash(hash, options.extraSensitiveKeys);
  const result: UrlState = { query };
  if (page !== undefined) {
    result.page = page;
  }
  if (component !== undefined) {
    result.component = component;
  }
  if (id !== undefined) {
    result.id = id;
  }
  if (cleanHash !== undefined) {
    result.hash = cleanHash;
  }
  if (time.range !== undefined) {
    result.range = time.range;
  }
  if (time.from !== undefined && time.to !== undefined) {
    result.from = time.from;
    result.to = time.to;
  }
  return result;
}

function isOwnedQueryKey(
  fullKey: string,
  prefix: string,
  managedSet: ReadonlySet<string> | null,
  stateQuery: Readonly<Record<string, string>>,
): boolean {
  const timeKeys = [`${prefix}range`, `${prefix}from`, `${prefix}to`];
  if (timeKeys.includes(fullKey)) {
    return true;
  }
  if (prefix.length > 0) {
    if (!fullKey.startsWith(prefix)) {
      return false;
    }
    const localKey = fullKey.slice(prefix.length);
    return managedSet ? managedSet.has(localKey) : true;
  }
  if (managedSet) {
    return managedSet.has(fullKey);
  }
  return Object.prototype.hasOwnProperty.call(stateQuery, fullKey);
}

export function serializeUrlState(
  state: UrlState,
  options: UrlStateOptions = {},
): string {
  const prefix = options.prefix ?? '';
  const mountPrefix = normalizeMountPrefix(options.mountPrefix);
  const managedSet = options.managedKeys ? new Set(options.managedKeys) : null;
  const preserveMode =
    options.preserveParams !== undefined ? options.preserveParams : true;

  // Build 3-segment path (`/<page>/<component>/<id>`) with default page omission.
  const pathSegments: string[] = [];
  const hasComponent =
    state.component !== undefined && isSafePathSegment(state.component);
  const hasId = hasComponent && state.id !== undefined && isSafePathSegment(state.id);

  if (state.page !== undefined && isSafePathSegment(state.page)) {
    const omitDefaultPage =
      options.defaultPage !== undefined &&
      state.page === options.defaultPage &&
      !hasComponent;
    if (!omitDefaultPage) {
      pathSegments.push(encodeURIComponent(state.page));
      if (hasComponent) {
        pathSegments.push(encodeURIComponent(state.component!));
        if (hasId) {
          pathSegments.push(encodeURIComponent(state.id!));
        }
      }
    }
  }

  const relPath = pathSegments.length > 0 ? `/${pathSegments.join('/')}` : '/';
  const fullPath =
    mountPrefix.length > 0
      ? relPath === '/'
        ? mountPrefix
        : `${mountPrefix}${relPath}`
      : relPath;

  const finalParams = new Map<string, string>();

  // Preserve non-owned parameters from baseQuery according to preserveParams policy.
  if (options.baseQuery && preserveMode !== false) {
    const preserveList = Array.isArray(preserveMode)
      ? new Set<string>(preserveMode)
      : null;
    for (const [k, v] of parseQueryEntries(options.baseQuery)) {
      if (isSensitiveQueryKey(k, options.extraSensitiveKeys)) {
        continue;
      }
      if (isOwnedQueryKey(k, prefix, managedSet, state.query)) {
        continue;
      }
      if (preserveList && !preserveList.has(k)) {
        continue;
      }
      finalParams.set(k, v);
    }
  }

  // Write instance query params with default & empty omission and sensitive-key filtering.
  for (const [localKey, value] of Object.entries(state.query)) {
    if (localKey.length === 0 || value.length === 0) {
      continue;
    }
    const fullKey = `${prefix}${localKey}`;
    if (
      isSensitiveQueryKey(localKey, options.extraSensitiveKeys) ||
      isSensitiveQueryKey(fullKey, options.extraSensitiveKeys)
    ) {
      continue;
    }
    if (options.defaults && options.defaults[localKey] === value) {
      continue;
    }
    finalParams.set(fullKey, value);
  }

  // Write strictly mutually exclusive time filter with defaultRange omission.
  const time = normalizeTimeFilter({
    range: state.range,
    from: state.from,
    to: state.to,
  });
  if (time.from !== undefined && time.to !== undefined) {
    finalParams.set(`${prefix}from`, String(time.from));
    finalParams.set(`${prefix}to`, String(time.to));
  } else if (time.range !== undefined && time.range !== options.defaultRange) {
    finalParams.set(`${prefix}range`, time.range);
  }

  const sortedKeys = Array.from(finalParams.keys()).sort();
  const queryString =
    sortedKeys.length > 0
      ? `?${sortedKeys
          .map(
            (k) =>
              `${encodeURIComponent(k)}=${encodeURIComponent(finalParams.get(k)!)}`,
          )
          .join('&')}`
      : '';

  const cleanHash =
    state.hash !== undefined
      ? sanitizeHash(state.hash, options.extraSensitiveKeys)
      : undefined;
  const hashString = cleanHash ? `#${cleanHash}` : '';

  return `${fullPath}${queryString}${hashString}`;
}

export interface UrlStatePatch {
  page?: string | null;
  component?: string | null;
  id?: string | null;
  hash?: string | null;
  query?: Record<string, string | null | undefined>;
  range?: TimeRangePreset | null;
  from?: number | null;
  to?: number | null;
}

export function patchUrlState(
  currentUrl: string,
  patch: UrlStatePatch,
  options: UrlStateOptions = {},
): string {
  const { search } = splitUrlParts(currentUrl);
  const current = parseUrlState(currentUrl, options);

  const nextQuery: Record<string, string> = { ...current.query };
  if (patch.query) {
    for (const [key, val] of Object.entries(patch.query)) {
      if (val === null || val === undefined || val === '') {
        delete nextQuery[key];
      } else {
        nextQuery[key] = val;
      }
    }
  }

  // Explicit time filter transition enforces range vs from/to mutual exclusion.
  let nextRange = current.range;
  let nextFrom = current.from;
  let nextTo = current.to;

  if (patch.from !== undefined || patch.to !== undefined) {
    nextFrom = patch.from ?? undefined;
    nextTo = patch.to ?? undefined;
    nextRange = undefined;
  } else if (patch.range !== undefined) {
    nextRange = patch.range ?? undefined;
    nextFrom = undefined;
    nextTo = undefined;
  }

  const nextState: UrlState = {
    page: patch.page === null ? undefined : (patch.page ?? current.page),
    component:
      patch.component === null
        ? undefined
        : (patch.component ?? current.component),
    id: patch.id === null ? undefined : (patch.id ?? current.id),
    hash: patch.hash === null ? undefined : (patch.hash ?? current.hash),
    query: nextQuery,
    range: nextRange,
    from: nextFrom,
    to: nextTo,
  };

  return serializeUrlState(nextState, {
    ...options,
    baseQuery: search,
  });
}

export function createMemoryRouter(initialUrl = '/'): MemoryRouter {
  const history: string[] = [initialUrl];
  const listeners = new Set<(url: string) => void>();

  function notify(url: string): void {
    for (const listener of listeners) {
      listener(url);
    }
  }

  return {
    getCurrentUrl(): string {
      return history[history.length - 1]!;
    },
    push(url: string): void {
      history.push(url);
      notify(url);
    },
    replace(url: string): void {
      history[history.length - 1] = url;
      notify(url);
    },
    subscribe(listener: (url: string) => void): () => void {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    getHistory(): readonly string[] {
      return [...history];
    },
  };
}
