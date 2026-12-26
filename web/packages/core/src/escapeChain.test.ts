import { describe, expect, it, vi } from 'vitest';
import {
  ESCAPE_LEVELS,
  WORKBENCH_ESCAPE_LEVELS,
  createEscapeChain,
} from './escapeChain.js';

describe('escapeChain: deterministic 8-level Escape priority stack', () => {
  it('consumes strictly one level per press in exact 8-level order and restores focus', () => {
    expect(ESCAPE_LEVELS).toEqual([
      'popover',
      'modal',
      'drawer',
      'approval',
      'search',
      'steer',
      'composer-blur',
      'idle',
    ]);

    const chain = createEscapeChain();
    const closedOrder: string[] = [];
    const focusRestored: string[] = [];

    // Register in deliberately reversed/scrambled order to prove priority arbitration.
    const scrambled = [
      'idle',
      'drawer',
      'composer-blur',
      'popover',
      'steer',
      'modal',
      'search',
      'approval',
    ] as const;

    const unsubscribers = new Map<string, () => void>();
    for (const level of scrambled) {
      const unsub = chain.register(
        level,
        () => {
          closedOrder.push(level);
          unsubscribers.get(level)?.();
          return true;
        },
        {
          id: `layer-${level}`,
          restoreFocus: () => focusRestored.push(level),
        },
      );
      unsubscribers.set(level, unsub);
    }

    expect(chain.size()).toBe(8);
    expect(chain.getActiveLevels()).toEqual([...ESCAPE_LEVELS]);

    for (const expectedLevel of ESCAPE_LEVELS) {
      const res = chain.handleEscape();
      expect(res).toEqual({
        consumed: true,
        level: expectedLevel,
        id: `layer-${expectedLevel}`,
      });
    }

    expect(closedOrder).toEqual([...ESCAPE_LEVELS]);
    expect(focusRestored).toEqual([...ESCAPE_LEVELS]);
    expect(chain.size()).toBe(0);
    expect(chain.handleEscape()).toEqual({ consumed: false, reason: 'unhandled' });
  });

  it('supports LIFO within same level, enabled guards, pass-through, IME safety, and clear', () => {
    const chain = createEscapeChain();
    const calls: string[] = [];
    let firstModalEnabled = false;

    const unsub1 = chain.register(
      'modal',
      () => {
        calls.push('modal-1');
      },
      { enabled: () => firstModalEnabled },
    );
    chain.register('modal', () => {
      calls.push('modal-2-declined');
      return false;
    });
    chain.register('modal', () => {
      calls.push('modal-3');
      return true;
    });
    chain.register('drawer', () => {
      calls.push('drawer');
      return true;
    });

    // IME composing suppresses Escape cleanly.
    expect(chain.handleEscape({ isComposing: true })).toEqual({
      consumed: false,
      reason: 'ime_composing',
    });
    expect(chain.handleEscape({ keyCode: 229 })).toEqual({
      consumed: false,
      reason: 'ime_composing',
    });
    expect(calls).toEqual([]);

    // LIFO: modal-3 fires first (highest index in 'modal').
    const first = chain.handleEscape();
    expect(first.consumed).toBe(true);
    expect(first.level).toBe('modal');
    expect(calls).toEqual(['modal-3']);

    // Idempotent unsubscribe & fallback when modal-1 disabled and modal-2 returns false.
    chain.clear();
    const unsubDecline = chain.register('modal', () => {
      calls.push('declined');
      return false;
    });
    chain.register('modal', () => {
      calls.push('disabled');
      return true;
    }, { enabled: () => false });
    chain.register('drawer', () => {
      calls.push('drawer-fallback');
    }, { enabled: () => true });

    expect(chain.getActiveLevels()).toEqual(['modal', 'drawer']);
    const fallbackRes = chain.handleEscape();
    expect(fallbackRes.consumed).toBe(true);
    expect(fallbackRes.level).toBe('drawer');
    expect(calls).toEqual(['modal-3', 'declined', 'drawer-fallback']);

    // Calling unsubscribe twice is a safe no-op.
    unsubDecline();
    unsubDecline();
    unsub1();
  });

  it('supports WORKBENCH_ESCAPE_LEVELS preset and rejects unknown levels', () => {
    const chain = createEscapeChain({ levels: WORKBENCH_ESCAPE_LEVELS });
    const handler = vi.fn(() => true);
    chain.register('fullscreen', handler);
    expect(chain.handleEscape().level).toBe('fullscreen');

    expect(() =>
      // @ts-expect-error testing runtime guard for invalid level
      chain.register('nonexistent', handler),
    ).toThrow('Unknown escape priority level: nonexistent');
  });
});
