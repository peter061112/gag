/**
 * Strict URL and path security guards blocking dangerous schemes, traversal,
 * null bytes, and stripping sensitive query/fragment parameters.
 *
 * Zero DOM globals or runtime URL constructor dependencies.
 */

export const BLOCKED_URL_SCHEMES = [
  'javascript',
  'data',
  'file',
  'vbscript',
] as const;

export type BlockedUrlScheme = (typeof BLOCKED_URL_SCHEMES)[number];

export const DEFAULT_SENSITIVE_QUERY_KEYS = [
  'token',
  'api_key',
  'key',
  'secret',
  'password',
  'authorization',
  'code',
  'cookie',
  'access_token',
  'refresh_token',
  'id_token',
  'auth',
  'passwd',
  'client_secret',
  'private_key',
  'apikey',
  'x_api_key',
  'bearer',
] as const;

const BLOCKED_SCHEME_SET: ReadonlySet<string> = new Set<string>(BLOCKED_URL_SCHEMES);
const DEFAULT_SENSITIVE_KEY_SET: ReadonlySet<string> = new Set<string>(
  DEFAULT_SENSITIVE_QUERY_KEYS,
);

const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/g;
const SCHEME_PREFIX_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):/;
const ENCODED_NULL_RE = /%00/i;
const RAW_TRAVERSAL_RE = /(?:^|[\\/])\.\.(?:$|[\\/])/;
const ENCODED_TRAVERSAL_RE =
  /(?:%2e%2e|%2e\.|\.%2e|%252e%252e|%5c\.\.|\.\.%5c)/i;

export interface UrlGuardOptions {
  allowRelative?: boolean;
  allowHttp?: boolean;
  allowedHosts?: readonly string[];
  extraSensitiveKeys?: readonly string[];
}

export type UrlRejectionReason =
  | 'empty'
  | 'null_byte'
  | 'blocked_scheme'
  | 'disallowed_scheme'
  | 'protocol_relative'
  | 'missing_host'
  | 'host_not_allowed'
  | 'relative_not_allowed'
  | 'path_traversal';

export type UrlValidationResult =
  | { ok: true; sanitizedUrl: string; strippedKeys: string[] }
  | { ok: false; reason: UrlRejectionReason };

function normalizeParamKey(key: string): string {
  return key.trim().toLowerCase().replace(/-/g, '_');
}

function buildSensitiveSet(extraKeys?: readonly string[]): ReadonlySet<string> {
  if (!extraKeys || extraKeys.length === 0) {
    return DEFAULT_SENSITIVE_KEY_SET;
  }
  const merged = new Set<string>(DEFAULT_SENSITIVE_KEY_SET);
  for (const key of extraKeys) {
    const norm = normalizeParamKey(key);
    if (norm.length > 0) {
      merged.add(norm);
    }
  }
  return merged;
}

function safeDecodeRepeated(input: string): string {
  let current = input;
  for (let i = 0; i < 3; i += 1) {
    try {
      const next = decodeURIComponent(current);
      if (next === current) {
        break;
      }
      current = next;
    } catch {
      break;
    }
  }
  return current;
}

export function hasNullByte(input: string): boolean {
  return input.includes('\u0000') || ENCODED_NULL_RE.test(input);
}

export function hasPathTraversal(input: string): boolean {
  if (RAW_TRAVERSAL_RE.test(input) || ENCODED_TRAVERSAL_RE.test(input)) {
    return true;
  }
  const decoded = safeDecodeRepeated(input);
  return RAW_TRAVERSAL_RE.test(decoded);
}

export function isSensitiveQueryKey(
  key: string,
  extraKeys?: readonly string[],
): boolean {
  const norm = normalizeParamKey(key);
  if (norm.length === 0) {
    return false;
  }
  return buildSensitiveSet(extraKeys).has(norm);
}

function decodeQueryKey(rawKey: string): string {
  const plusAsSpace = rawKey.replace(/\+/g, ' ');
  try {
    return decodeURIComponent(plusAsSpace);
  } catch {
    return plusAsSpace;
  }
}

export interface StripQueryResult {
  search: string;
  strippedKeys: string[];
}

export function stripSensitiveQueryParams(
  search: string,
  extraKeys?: readonly string[],
): StripQueryResult {
  const raw = search.startsWith('?') ? search.slice(1) : search;
  if (raw.length === 0) {
    return { search: '', strippedKeys: [] };
  }
  const sensitiveSet = buildSensitiveSet(extraKeys);
  const kept: string[] = [];
  const strippedKeys: string[] = [];

  for (const part of raw.split('&')) {
    if (part.length === 0) {
      continue;
    }
    const eqIdx = part.indexOf('=');
    const rawKey = eqIdx >= 0 ? part.slice(0, eqIdx) : part;
    const decodedKey = decodeQueryKey(rawKey);
    const norm = normalizeParamKey(decodedKey);
    if (sensitiveSet.has(norm)) {
      strippedKeys.push(decodedKey);
      continue;
    }
    kept.push(part);
  }

  return {
    search: kept.length > 0 ? `?${kept.join('&')}` : '',
    strippedKeys,
  };
}

function stripSensitiveFragment(
  fragment: string,
  extraKeys?: readonly string[],
): { hash: string; strippedKeys: string[] } {
  if (fragment.length === 0) {
    return { hash: '', strippedKeys: [] };
  }
  const qIdx = fragment.indexOf('?');
  if (qIdx >= 0) {
    const base = fragment.slice(0, qIdx);
    const queryRes = stripSensitiveQueryParams(fragment.slice(qIdx + 1), extraKeys);
    const rebuilt = `${base}${queryRes.search}`;
    return {
      hash: rebuilt.length > 0 ? `#${rebuilt}` : '',
      strippedKeys: queryRes.strippedKeys,
    };
  }
  if (fragment.includes('=')) {
    const queryRes = stripSensitiveQueryParams(fragment, extraKeys);
    const cleaned = queryRes.search.startsWith('?')
      ? queryRes.search.slice(1)
      : '';
    return {
      hash: cleaned.length > 0 ? `#${cleaned}` : '',
      strippedKeys: queryRes.strippedKeys,
    };
  }
  return { hash: `#${fragment}`, strippedKeys: [] };
}

function splitUrlTail(input: string): {
  base: string;
  query: string;
  fragment: string;
} {
  let rest = input;
  let fragment = '';
  const hashIdx = rest.indexOf('#');
  if (hashIdx >= 0) {
    fragment = rest.slice(hashIdx + 1);
    rest = rest.slice(0, hashIdx);
  }
  let query = '';
  const qIdx = rest.indexOf('?');
  if (qIdx >= 0) {
    query = rest.slice(qIdx + 1);
    rest = rest.slice(0, qIdx);
  }
  return { base: rest, query, fragment };
}

function extractHostFromAuthority(authority: string): string {
  const atIdx = authority.lastIndexOf('@');
  const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
  if (hostPort.startsWith('[')) {
    const closeIdx = hostPort.indexOf(']');
    if (closeIdx < 0) {
      return '';
    }
    return hostPort.slice(0, closeIdx + 1).toLowerCase();
  }
  const colonIdx = hostPort.indexOf(':');
  const host = colonIdx >= 0 ? hostPort.slice(0, colonIdx) : hostPort;
  return host.toLowerCase();
}

function isHostAllowed(host: string, allowedHosts: readonly string[]): boolean {
  const lowerHost = host.toLowerCase();
  for (const rawPattern of allowedHosts) {
    const pattern = rawPattern.trim().toLowerCase();
    if (pattern.length === 0) {
      continue;
    }
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(1);
      if (lowerHost.endsWith(suffix) && lowerHost.length > suffix.length) {
        return true;
      }
    } else if (lowerHost === pattern) {
      return true;
    }
  }
  return false;
}

export function validateUrl(
  rawUrl: string,
  options: UrlGuardOptions = {},
): UrlValidationResult {
  if (hasNullByte(rawUrl)) {
    return { ok: false, reason: 'null_byte' };
  }

  const trimmed = rawUrl.trim();
  if (trimmed.length === 0) {
    return { ok: false, reason: 'empty' };
  }

  // Strip embedded ASCII control chars before inspecting scheme to block obfuscated payloads.
  const schemeProbe = trimmed.replace(CONTROL_CHARS_RE, '');
  const schemeMatch = SCHEME_PREFIX_RE.exec(schemeProbe);

  if (schemeMatch) {
    const scheme = schemeMatch[1]!.toLowerCase();
    if (BLOCKED_SCHEME_SET.has(scheme)) {
      return { ok: false, reason: 'blocked_scheme' };
    }
    const allowHttp = options.allowHttp !== false;
    if (scheme !== 'https' && !(allowHttp && scheme === 'http')) {
      return { ok: false, reason: 'disallowed_scheme' };
    }

    const afterScheme = schemeProbe.slice(schemeMatch[0].length);
    if (!afterScheme.startsWith('//')) {
      return { ok: false, reason: 'missing_host' };
    }
    const { base, query, fragment } = splitUrlTail(afterScheme.slice(2));
    if (base.includes('\\')) {
      return { ok: false, reason: 'path_traversal' };
    }
    const slashIdx = base.indexOf('/');
    const authority = slashIdx >= 0 ? base.slice(0, slashIdx) : base;
    const pathPart = slashIdx >= 0 ? base.slice(slashIdx) : '';

    const host = extractHostFromAuthority(authority);
    if (host.length === 0) {
      return { ok: false, reason: 'missing_host' };
    }
    if (options.allowedHosts && !isHostAllowed(host, options.allowedHosts)) {
      return { ok: false, reason: 'host_not_allowed' };
    }
    if (hasPathTraversal(pathPart)) {
      return { ok: false, reason: 'path_traversal' };
    }

    const cleanQuery = stripSensitiveQueryParams(query, options.extraSensitiveKeys);
    const cleanHash = stripSensitiveFragment(fragment, options.extraSensitiveKeys);
    const sanitizedUrl = `${scheme}://${authority}${pathPart}${cleanQuery.search}${cleanHash.hash}`;

    return {
      ok: true,
      sanitizedUrl,
      strippedKeys: [...cleanQuery.strippedKeys, ...cleanHash.strippedKeys],
    };
  }

  if (schemeProbe.startsWith('//')) {
    return { ok: false, reason: 'protocol_relative' };
  }
  if (options.allowRelative === false) {
    return { ok: false, reason: 'relative_not_allowed' };
  }

  const { base, query, fragment } = splitUrlTail(schemeProbe);
  if (hasPathTraversal(base) || base.includes('\\')) {
    return { ok: false, reason: 'path_traversal' };
  }

  const cleanQuery = stripSensitiveQueryParams(query, options.extraSensitiveKeys);
  const cleanHash = stripSensitiveFragment(fragment, options.extraSensitiveKeys);
  const sanitizedUrl = `${base}${cleanQuery.search}${cleanHash.hash}`;

  return {
    ok: true,
    sanitizedUrl,
    strippedKeys: [...cleanQuery.strippedKeys, ...cleanHash.strippedKeys],
  };
}

export function sanitizeUrl(
  rawUrl: string,
  options: UrlGuardOptions = {},
): string | null {
  const result = validateUrl(rawUrl, options);
  return result.ok ? result.sanitizedUrl : null;
}

export function isSafeUrl(
  rawUrl: string,
  options: UrlGuardOptions = {},
): boolean {
  return validateUrl(rawUrl, options).ok;
}

export function isSafeHttpUrl(rawUrl: string): boolean {
  return validateUrl(rawUrl, { allowRelative: false, allowHttp: true }).ok;
}

export function isSafeRelativePath(path: string): boolean {
  if (path.length === 0 || hasNullByte(path)) {
    return false;
  }
  const stripped = path.replace(CONTROL_CHARS_RE, '');
  if (
    stripped.startsWith('/') ||
    stripped.startsWith('\\') ||
    stripped.includes('\\') ||
    SCHEME_PREFIX_RE.test(stripped)
  ) {
    return false;
  }
  return !hasPathTraversal(stripped);
}
