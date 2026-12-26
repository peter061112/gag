import { describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_JUMP_LOCK_MS,
  DEFAULT_STICKY_THRESHOLD_PX,
  computeDistanceFromBottom,
  createScrollEngine,
} from './scrollEngine.js';

describe('scrollEngine: 32px stickiness threshold & 900ms jump lock', () => {
  it('computes distance from bottom and clamps negative overflow to 0', () => {
    expect(
      computeDistanceFromBottom({
        scrollTop: 500,
        scrollHeight: 1000,
        clientHeight: 400,
      }),
    ).toBe(100);
    expect(
      computeDistanceFromBottom({
        scrollTop: 700,
        scrollHeight: 1000,
        clientHeight: 400,
      }),
    ).toBe(0);
  });

  it('enforces the exact 32px bottom stickiness boundary (31px/32px pinned, 33px unpinned)', () => {
    let now = 1000;
    const engine = createScrollEngine({ now: () => now });
    expect(engine.stickyThresholdPx).toBe(DEFAULT_STICKY_THRESHOLD_PX);
    expect(engine.jumpLockMs).toBe(DEFAULT_JUMP_LOCK_MS);
    expect(engine.getSnapshot().pinned).toBe(true);

    // 31px away -> remains pinned
    const s31 = engine.onScroll({
      scrollTop: 569,
      scrollHeight: 1000,
      clientHeight: 400,
    });
    expect(s31.distanceFromBottom).toBe(31);
    expect(s31.pinned).toBe(true);
    expect(s31.showScrollToBottom).toBe(false);

    // 32px away -> remains pinned
    const s32 = engine.onScroll({
      scrollTop: 568,
      scrollHeight: 1000,
      clientHeight: 400,
    });
    expect(s32.distanceFromBottom).toBe(32);
    expect(s32.pinned).toBe(true);

    // 33px away -> immediately unpinned
    const s33 = engine.onScroll({
      scrollTop: 567,
      scrollHeight: 1000,
      clientHeight: 400,
    });
    expect(s33.distanceFromBottom).toBe(33);
    expect(s33.pinned).toBe(false);
    expect(s33.showScrollToBottom).toBe(true);

    // Streaming content growth MUST NOT fight user when unpinned
    const growth = engine.onContentGrowth({
      scrollTop: 567,
      scrollHeight: 1400,
      clientHeight: 400,
    });
    expect(growth).toEqual({ shouldScrollToBottom: false, targetScrollTop: null });
  });

  it('enforces the 900ms programmatic jump lock (850ms locked, 950ms unlocked)', () => {
    let now = 5000;
    const engine = createScrollEngine({ now: () => now });

    // Programmatic anchor jump sets pinned=false and locks for 900ms.
    const jumped = engine.triggerProgrammaticJump();
    expect(jumped.pinned).toBe(false);
    expect(jumped.jumpLocked).toBe(true);
    expect(jumped.jumpLockedUntilMs).toBe(5900);

    // At 850ms, inertia scroll near bottom must NOT mistakenly re-pin.
    now = 5850;
    expect(engine.isJumpLocked()).toBe(true);
    const duringLock = engine.onScroll({
      scrollTop: 600,
      scrollHeight: 1000,
      clientHeight: 400,
    });
    expect(duringLock.pinned).toBe(false);
    expect(duringLock.jumpLocked).toBe(true);

    // At 950ms, lock has expired and normal <=32px detection resumes.
    now = 5950;
    expect(engine.isJumpLocked()).toBe(false);
    const afterLock = engine.onScroll({
      scrollTop: 600,
      scrollHeight: 1000,
      clientHeight: 400,
    });
    expect(afterLock.pinned).toBe(true);
    expect(afterLock.jumpLocked).toBe(false);
  });

  it('supports scrollToBottom, content growth auto-scroll, branch switch reset, composer decoupling, and subscriptions', () => {
    let now = 2000;
    const engine = createScrollEngine({ initialPinned: false, now: () => now });
    const listener = vi.fn();
    const unsub = engine.subscribe(listener);

    // Explicit scrollToBottom pins and locks against immediate inertia bounce.
    const pinnedSnap = engine.scrollToBottom();
    expect(pinnedSnap.pinned).toBe(true);
    expect(pinnedSnap.jumpLocked).toBe(true);

    // Inertia scroll at +200ms does not unpin.
    now = 2200;
    expect(
      engine.onScroll({ scrollTop: 100, scrollHeight: 1000, clientHeight: 400 }).pinned,
    ).toBe(true);

    // Content growth while pinned requests scroll to bottom.
    const grow = engine.onContentGrowth({
      scrollTop: 600,
      scrollHeight: 1200,
      clientHeight: 400,
    });
    expect(grow).toEqual({ shouldScrollToBottom: true, targetScrollTop: 800 });

    // Branch switch resets viewport with custom lock duration.
    const branchSnap = engine.resetForBranchSwitch({ pinToBottom: false, lockMs: 900 });
    expect(branchSnap.pinned).toBe(false);
    expect(branchSnap.showScrollToBottom).toBe(true);

    // Expanding composer hides scroll-to-bottom button cleanly.
    const expandedSnap = engine.setComposerExpanded(true);
    expect(expandedSnap.composerExpanded).toBe(true);
    expect(expandedSnap.showScrollToBottom).toBe(false);

    const collapsedSnap = engine.setComposerExpanded(false);
    expect(collapsedSnap.showScrollToBottom).toBe(true);

    expect(listener).toHaveBeenCalled();
    const countBefore = listener.mock.calls.length;
    unsub();
    engine.setComposerExpanded(true);
    expect(listener.mock.calls.length).toBe(countBefore);

    // Default clock construction works cleanly without custom options.
    const defaultEngine = createScrollEngine();
    expect(defaultEngine.getSnapshot().pinned).toBe(true);
  });
});
