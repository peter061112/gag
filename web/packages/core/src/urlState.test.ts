import { describe, expect, it, vi } from 'vitest';
import {
  TIME_RANGE_PRESETS,
  createMemoryRouter,
  isTimeRangePreset,
  isValidTimeBounds,
  normalizeTimeFilter,
  parseUrlState,
  patchUrlState,
  serializeUrlState,
} from './urlState.js';

describe('urlState: 4-segment URL state, prefix isolation, preserveParams, and range vs from/to', () => {
  it('enforces strict mutual exclusion between range and from/to', () => {
    expect(TIME_RANGE_PRESETS).toEqual(['1h', '6h', '24h', '7d', '30d']);
    expect(isTimeRangePreset('24h')).toBe(true);
    expect(isTimeRangePreset('99d')).toBe(false);

    expect(isValidTimeBounds(100, 200)).toBe(true);
    expect(isValidTimeBounds(200, 200)).toBe(false);
    expect(isValidTimeBounds(-1, 200)).toBe(false);

    // Valid (from, to) always beats range.
    expect(normalizeTimeFilter({ range: '24h', from: 1000, to: 2000 })).toEqual({
      from: 1000,
      to: 2000,
    });
    expect(normalizeTimeFilter({ range: '24h', from: '1000', to: '2000' })).toEqual({
      from: 1000,
      to: 2000,
    });

    // Invalid/partial bounds fall back to valid range or {}.
    expect(normalizeTimeFilter({ range: '7d', from: 2000, to: 1000 })).toEqual({
      range: '7d',
    });
    expect(normalizeTimeFilter({ range: '6h', from: 'abc', to: 2000 })).toEqual({
      range: '6h',
    });
    expect(normalizeTimeFilter({ range: '6h', from: -5, to: 2000 })).toEqual({
      range: '6h',
    });
    expect(normalizeTimeFilter({ range: '6h', from: '0', to: '2000' })).toEqual({
      range: '6h',
    });
    expect(normalizeTimeFilter({ range: 'bad', from: null, to: undefined })).toEqual(
      {},
    );
  });

  it('parses and serializes 4-segment /<page>/<component>/<id>?query#hash with default omission', () => {
    const parsed = parseUrlState(
      'https://app.example.com/sessions/thread/s-42?q=latency&panel=tasks&range=24h&token=abc#msg-7',
      {
        defaults: { sort: 'recent', panel: 'tasks' },
      },
    );
    expect(parsed).toEqual({
      page: 'sessions',
      component: 'thread',
      id: 's-42',
      hash: 'msg-7',
      query: { sort: 'recent', panel: 'tasks', q: 'latency' },
      range: '24h',
    });

    // Serializing omits default values (`sort=recent`, `panel=tasks`) and default range (`24h`).
    const serialized = serializeUrlState(parsed, {
      defaults: { sort: 'recent', panel: 'tasks' },
      defaultRange: '24h',
    });
    expect(serialized).toBe('/sessions/thread/s-42?q=latency#msg-7');

    // Default page omitted when no component/id follow.
    expect(
      serializeUrlState(
        { page: 'sessions', query: {} },
        { defaultPage: 'sessions' },
      ),
    ).toBe('/');

    // Mount prefix handled cleanly on parse & serialize.
    expect(
      parseUrlState('/assistant/sessions/thread/s-9?q=a', {
        mountPrefix: '/assistant/',
      }),
    ).toEqual({
      page: 'sessions',
      component: 'thread',
      id: 's-9',
      query: { q: 'a' },
    });
    expect(
      parseUrlState('/assistant', { mountPrefix: 'assistant', defaultPage: 'home' }),
    ).toEqual({
      page: 'home',
      query: {},
    });
    expect(
      parseUrlState('/other/page', { mountPrefix: '/' }),
    ).toEqual({
      page: 'other',
      component: 'page',
      query: {},
    });
    expect(
      serializeUrlState(
        { query: {} },
        { mountPrefix: 'assistant' },
      ),
    ).toBe('/assistant');
    expect(
      serializeUrlState(
        { page: 'sessions', query: {} },
        { mountPrefix: '/assistant' },
      ),
    ).toBe('/assistant/sessions');

    // Full URL with no trailing slash after host, malformed encodings, traversal segments, and sensitive hash.
    expect(parseUrlState('https://app.example.com')).toEqual({ query: {} });
    expect(parseUrlState('/sessions/..%2fadmin/s1?a=1&&flag&%ZZ=v#token=abc&tab=2')).toEqual({
      page: 'sessions',
      hash: 'tab=2',
      query: { a: '1', flag: '', '%ZZ': 'v' },
    });
    expect(parseUrlState('/a/b/c/d#token=abc')).toEqual({
      page: 'a',
      component: 'b',
      id: 'c',
      query: {},
    });
    expect(
      serializeUrlState({
        page: 'a',
        component: 'b',
        query: { '': 'ignored', empty: '', token: 'abc', ok: '1' },
        hash: '#anchor\u0000bad',
      }),
    ).toBe('/a/b?ok=1');
  });

  it('isolates multi-instance prefix params and enforces preserveParams policies', () => {
    const startUrl =
      '/workbench/chat/s1?tenant=acme&left_q=foo&left_range=6h&right_q=bar&right_from=100&right_to=200&token=abc';

    const leftState = parseUrlState(startUrl, { prefix: 'left_' });
    const rightState = parseUrlState(startUrl, { prefix: 'right_' });
    expect(leftState.query).toEqual({ q: 'foo' });
    expect(leftState.range).toBe('6h');
    expect(rightState.query).toEqual({ q: 'bar' });
    expect(rightState.from).toBe(100);
    expect(rightState.to).toBe(200);

    // Updating left instance switches range -> from/to without touching right instance or tenant.
    const afterLeft = patchUrlState(
      startUrl,
      { query: { q: 'updated', drop: null }, from: 500, to: 900 },
      { prefix: 'left_', preserveParams: true },
    );
    expect(afterLeft).toBe(
      '/workbench/chat/s1?left_from=500&left_q=updated&left_to=900&right_from=100&right_q=bar&right_to=200&tenant=acme',
    );

    // Switching right instance from custom bounds back to preset range clears right_from & right_to.
    const afterRight = patchUrlState(
      afterLeft,
      { range: '7d', hash: 'end' },
      { prefix: 'right_' },
    );
    expect(afterRight).toBe(
      '/workbench/chat/s1?left_from=500&left_q=updated&left_to=900&right_q=bar&right_range=7d&tenant=acme#end',
    );

    // Explicit preserveParams allowlist keeps only named host params.
    const explicitPreserve = serializeUrlState(
      { page: 'workbench', query: { q: 'hi' } },
      {
        prefix: 'left_',
        baseQuery: 'tenant=acme&utm=camp&token=abc&left_q=old',
        preserveParams: ['tenant'],
      },
    );
    expect(explicitPreserve).toBe('/workbench?left_q=hi&tenant=acme');

    // preserveParams: false drops unrelated host params.
    const dropHost = serializeUrlState(
      { page: 'workbench', query: { q: 'hi' } },
      {
        prefix: 'left_',
        baseQuery: 'tenant=acme',
        preserveParams: false,
      },
    );
    expect(dropHost).toBe('/workbench?left_q=hi');

    // managedKeys limits ownership cleanly (both prefixed and unprefixed).
    const parsedManaged = parseUrlState('/p?left_=empty&left_a=1&left_b=2&other=3', {
      prefix: 'left_',
      managedKeys: ['a'],
    });
    expect(parsedManaged.query).toEqual({ a: '1' });

    const parsedUnprefixedManaged = parseUrlState('/p?a=1&b=2', {
      managedKeys: ['a'],
    });
    expect(parsedUnprefixedManaged.query).toEqual({ a: '1' });

    const patchedManaged = patchUrlState(
      '/p?a=1&b=2',
      { query: { a: '9' }, page: null, component: null, id: null, hash: null, range: null },
      { managedKeys: ['a'] },
    );
    expect(patchedManaged).toBe('/?a=9&b=2');

    const patchedPrefixedManaged = serializeUrlState(
      { query: { a: '9' } },
      { prefix: 'p_', managedKeys: ['a'], baseQuery: 'p_a=1&p_other=2' },
    );
    expect(patchedPrefixedManaged).toBe('/?p_a=9&p_other=2');

    // Unprefixed without managedKeys preserves non-state baseQuery params (including leading '?').
    const patchedUnprefixed = serializeUrlState(
      { query: { q: 'new' } },
      { baseQuery: '?q=old&keep=yes' },
    );
    expect(patchedUnprefixed).toBe('/?keep=yes&q=new');

    // Clearing explicit from/to bounds via null removes time params cleanly.
    const clearedBounds = patchUrlState('/p?from=100&to=200&q=ok', {
      from: null,
      to: null,
    });
    expect(clearedBounds).toBe('/p?q=ok');
  });

  it('provides createMemoryRouter adapter for headless routing', () => {
    const router = createMemoryRouter('/sessions');
    const listener = vi.fn();
    const unsub = router.subscribe(listener);

    expect(router.getCurrentUrl()).toBe('/sessions');
    router.push('/sessions/thread/s1');
    expect(router.getCurrentUrl()).toBe('/sessions/thread/s1');
    router.replace('/sessions/thread/s1?panel=tasks');
    expect(router.getCurrentUrl()).toBe('/sessions/thread/s1?panel=tasks');
    expect(router.getHistory()).toEqual([
      '/sessions',
      '/sessions/thread/s1?panel=tasks',
    ]);
    expect(listener).toHaveBeenCalledTimes(2);

    unsub();
    router.push('/sessions/thread/s2');
    expect(listener).toHaveBeenCalledTimes(2);

    expect(createMemoryRouter().getCurrentUrl()).toBe('/');
  });
});
