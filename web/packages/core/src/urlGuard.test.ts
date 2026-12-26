import { describe, expect, it } from 'vitest';
import {
  BLOCKED_URL_SCHEMES,
  DEFAULT_SENSITIVE_QUERY_KEYS,
  hasNullByte,
  hasPathTraversal,
  isSafeHttpUrl,
  isSafeRelativePath,
  isSafeUrl,
  isSensitiveQueryKey,
  sanitizeUrl,
  stripSensitiveQueryParams,
  validateUrl,
} from './urlGuard.js';

describe('urlGuard: dangerous schemes, traversal, null bytes, and sensitive keys', () => {
  it('blocks javascript, data, file, vbscript, and disallowed schemes including obfuscation', () => {
    expect(BLOCKED_URL_SCHEMES).toEqual(['javascript', 'data', 'file', 'vbscript']);

    expect(validateUrl('javascript:alert(1)')).toEqual({
      ok: false,
      reason: 'blocked_scheme',
    });
    expect(validateUrl('  JaVa\tScRiPt:alert(1) ')).toEqual({
      ok: false,
      reason: 'blocked_scheme',
    });
    expect(validateUrl('data:text/html,<script>alert(1)</script>')).toEqual({
      ok: false,
      reason: 'blocked_scheme',
    });
    expect(validateUrl('file:///etc/passwd')).toEqual({
      ok: false,
      reason: 'blocked_scheme',
    });
    expect(validateUrl('vbscript:msgbox(1)')).toEqual({
      ok: false,
      reason: 'blocked_scheme',
    });
    expect(validateUrl('ftp://files.example.com/a.bin')).toEqual({
      ok: false,
      reason: 'disallowed_scheme',
    });
    expect(validateUrl('http://example.com', { allowHttp: false })).toEqual({
      ok: false,
      reason: 'disallowed_scheme',
    });
    expect(validateUrl('   ')).toEqual({ ok: false, reason: 'empty' });
  });

  it('blocks null bytes and path traversal in raw and encoded forms', () => {
    expect(hasNullByte('safe.txt')).toBe(false);
    expect(hasNullByte('bad\u0000.txt')).toBe(true);
    expect(hasNullByte('/path%00.js')).toBe(true);
    expect(validateUrl('https://example.com/a%00b')).toEqual({
      ok: false,
      reason: 'null_byte',
    });

    expect(hasPathTraversal('docs/guide.md')).toBe(false);
    expect(hasPathTraversal('../etc/passwd')).toBe(true);
    expect(hasPathTraversal('a/../../b')).toBe(true);
    expect(hasPathTraversal('/%2e%2e/secret')).toBe(true);
    expect(hasPathTraversal('/%2e./secret')).toBe(true);
    expect(hasPathTraversal('/.%2e/secret')).toBe(true);
    expect(hasPathTraversal('/%252e%252e/secret')).toBe(true);
    expect(hasPathTraversal('/%25252e%25252e/secret')).toBe(true);
    expect(hasPathTraversal('/%ZZ/normal')).toBe(false);

    expect(validateUrl('https://example.com/a/../b')).toEqual({
      ok: false,
      reason: 'path_traversal',
    });
    expect(validateUrl('/sessions/%2e%2e/admin')).toEqual({
      ok: false,
      reason: 'path_traversal',
    });
    expect(validateUrl('/sessions\\admin')).toEqual({
      ok: false,
      reason: 'path_traversal',
    });
  });

  it('validates hosts, IPv6, allowlists, and relative/protocol-relative policies', () => {
    expect(validateUrl('https:example.com/path')).toEqual({
      ok: false,
      reason: 'missing_host',
    });
    expect(validateUrl('https://:8080/path')).toEqual({
      ok: false,
      reason: 'missing_host',
    });
    expect(validateUrl('https://[::1/path')).toEqual({
      ok: false,
      reason: 'missing_host',
    });
    expect(validateUrl('https://[::1]:8080/ok')).toEqual({
      ok: true,
      sanitizedUrl: 'https://[::1]:8080/ok',
      strippedKeys: [],
    });
    expect(validateUrl('https://user@example.com/ok').ok).toBe(true);
    expect(validateUrl('https://example.com').ok).toBe(true);

    expect(validateUrl('//evil.example/path')).toEqual({
      ok: false,
      reason: 'protocol_relative',
    });
    expect(validateUrl('/sessions/abc', { allowRelative: false })).toEqual({
      ok: false,
      reason: 'relative_not_allowed',
    });

    const hostOpts = { allowedHosts: ['docs.example.com', '*.trusted.dev', '  '] };
    expect(validateUrl('https://docs.example.com/intro', hostOpts).ok).toBe(true);
    expect(validateUrl('https://api.trusted.dev/v1', hostOpts).ok).toBe(true);
    expect(validateUrl('https://trusted.dev/v1', hostOpts)).toEqual({
      ok: false,
      reason: 'host_not_allowed',
    });
    expect(validateUrl('https://untrusted.org/v1', hostOpts)).toEqual({
      ok: false,
      reason: 'host_not_allowed',
    });

    // M-16: reject backslash inside URL authority or path (before ? / #) so
    // browser backslash-to-slash normalization cannot bypass allowedHosts.
    expect(
      validateUrl('https://evil.com\\@allowed.com', {
        allowedHosts: ['allowed.com'],
      }),
    ).toEqual({
      ok: false,
      reason: 'path_traversal',
    });
    expect(validateUrl('https://evil.com\\@allowed.com')).toEqual({
      ok: false,
      reason: 'path_traversal',
    });
    expect(
      validateUrl('https://allowed.com/docs\\secret', {
        allowedHosts: ['allowed.com'],
      }),
    ).toEqual({
      ok: false,
      reason: 'path_traversal',
    });
  });

  it('strips sensitive query and fragment keys while preserving safe params', () => {
    expect(DEFAULT_SENSITIVE_QUERY_KEYS).toContain('token');
    expect(DEFAULT_SENSITIVE_QUERY_KEYS).toContain('api_key');
    expect(DEFAULT_SENSITIVE_QUERY_KEYS).toContain('key');
    expect(DEFAULT_SENSITIVE_QUERY_KEYS).toContain('secret');
    expect(DEFAULT_SENSITIVE_QUERY_KEYS).toContain('password');
    expect(DEFAULT_SENSITIVE_QUERY_KEYS).toContain('authorization');
    expect(DEFAULT_SENSITIVE_QUERY_KEYS).toContain('code');

    expect(isSensitiveQueryKey('token')).toBe(true);
    expect(isSensitiveQueryKey('API-KEY')).toBe(true);
    expect(isSensitiveQueryKey('custom_pin', ['custom-pin', ' '])).toBe(true);
    expect(isSensitiveQueryKey('q')).toBe(false);
    expect(isSensitiveQueryKey('   ')).toBe(false);

    expect(stripSensitiveQueryParams('')).toEqual({ search: '', strippedKeys: [] });
    expect(
      stripSensitiveQueryParams(
        '?q=hello&&token=abc&api_key=demo1&key=k1&secret=s1&password=p1&authorization=b1&code=c1&panel=tasks&flag&bad%ZZ=1',
      ),
    ).toEqual({
      search: '?q=hello&panel=tasks&flag&bad%ZZ=1',
      strippedKeys: [
        'token',
        'api_key',
        'key',
        'secret',
        'password',
        'authorization',
        'code',
      ],
    });

    const abs = validateUrl(
      'https://example.com/chat?q=hi&token=abc&api_key=demo1#sec?secret=s1&view=1',
    );
    expect(abs).toEqual({
      ok: true,
      sanitizedUrl: 'https://example.com/chat?q=hi#sec?view=1',
      strippedKeys: ['token', 'api_key', 'secret'],
    });

    const fragOnly = validateUrl('/chat/s1?q=ok#token=abc&tab=2');
    expect(fragOnly).toEqual({
      ok: true,
      sanitizedUrl: '/chat/s1?q=ok#tab=2',
      strippedKeys: ['token'],
    });

    const fragStrippedEmpty = validateUrl('/chat/s1#token=abc');
    expect(fragStrippedEmpty).toEqual({
      ok: true,
      sanitizedUrl: '/chat/s1',
      strippedKeys: ['token'],
    });

    const fragAnchor = validateUrl('/chat/s1#msg-42');
    expect(fragAnchor).toEqual({
      ok: true,
      sanitizedUrl: '/chat/s1#msg-42',
      strippedKeys: [],
    });

    const fragQueryEmpty = validateUrl('/chat/s1#?token=abc');
    expect(fragQueryEmpty).toEqual({
      ok: true,
      sanitizedUrl: '/chat/s1',
      strippedKeys: ['token'],
    });
  });

  it('provides sanitizeUrl, isSafeUrl, isSafeHttpUrl, and isSafeRelativePath helpers', () => {
    expect(sanitizeUrl('https://example.com/a?token=abc&ok=1')).toBe(
      'https://example.com/a?ok=1',
    );
    expect(sanitizeUrl('javascript:void(0)')).toBeNull();
    expect(isSafeUrl('/sessions/1')).toBe(true);
    expect(isSafeUrl('data:text/plain,hi')).toBe(false);

    expect(isSafeHttpUrl('https://example.com/doc')).toBe(true);
    expect(isSafeHttpUrl('http://localhost:8080/doc')).toBe(true);
    expect(isSafeHttpUrl('/relative/path')).toBe(false);
    expect(isSafeHttpUrl('javascript:alert(1)')).toBe(false);

    expect(isSafeRelativePath('src/index.ts')).toBe(true);
    expect(isSafeRelativePath('')).toBe(false);
    expect(isSafeRelativePath('/abs/path')).toBe(false);
    expect(isSafeRelativePath('\\win\\path')).toBe(false);
    expect(isSafeRelativePath('a\\b')).toBe(false);
    expect(isSafeRelativePath('file:foo')).toBe(false);
    expect(isSafeRelativePath('a/../b')).toBe(false);
    expect(isSafeRelativePath('a\u0000b')).toBe(false);
  });
});
