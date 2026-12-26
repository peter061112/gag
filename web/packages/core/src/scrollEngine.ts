/**
 * Headless single-container scroll engine enforcing:
 * - 32px bottom stickiness threshold (<= 32px pinned, > 32px unpinned)
 * - 900ms programmatic jump lock (immune to inertia scroll & user-vs-streaming fighting)
 * - Decoupled scroll-to-bottom button visibility (hidden when composer is expanded)
 *
 * Zero DOM dependencies.
 */

export const DEFAULT_STICKY_THRESHOLD_PX = 32;
export const DEFAULT_JUMP_LOCK_MS = 900;

export interface ScrollMetrics {
  scrollTop: number;
  scrollHeight: number;
  clientHeight: number;
}

export interface ScrollEngineOptions {
  stickyThresholdPx?: number;
  jumpLockMs?: number;
  initialPinned?: boolean;
  now?: () => number;
}

export interface ScrollEngineSnapshot {
  pinned: boolean;
  showScrollToBottom: boolean;
  composerExpanded: boolean;
  distanceFromBottom: number;
  jumpLocked: boolean;
  jumpLockedUntilMs: number;
}

export interface ProgrammaticJumpOptions {
  pinToBottom?: boolean;
  lockMs?: number;
}

export interface ContentGrowthResult {
  shouldScrollToBottom: boolean;
  targetScrollTop: number | null;
}

export type ScrollEngineListener = (snapshot: ScrollEngineSnapshot) => void;

export interface ScrollEngine {
  readonly stickyThresholdPx: number;
  readonly jumpLockMs: number;
  getSnapshot(nowMs?: number): ScrollEngineSnapshot;
  isJumpLocked(nowMs?: number): boolean;
  onScroll(metrics: ScrollMetrics, nowMs?: number): ScrollEngineSnapshot;
  onContentGrowth(metrics: ScrollMetrics, nowMs?: number): ContentGrowthResult;
  triggerProgrammaticJump(
    options?: ProgrammaticJumpOptions,
    nowMs?: number,
  ): ScrollEngineSnapshot;
  scrollToBottom(nowMs?: number): ScrollEngineSnapshot;
  resetForBranchSwitch(
    options?: ProgrammaticJumpOptions,
    nowMs?: number,
  ): ScrollEngineSnapshot;
  setComposerExpanded(expanded: boolean, nowMs?: number): ScrollEngineSnapshot;
  subscribe(listener: ScrollEngineListener): () => void;
}

export function computeDistanceFromBottom(metrics: ScrollMetrics): number {
  return Math.max(0, metrics.scrollHeight - metrics.clientHeight - metrics.scrollTop);
}

export function createScrollEngine(
  options: ScrollEngineOptions = {},
): ScrollEngine {
  const stickyThresholdPx = options.stickyThresholdPx ?? DEFAULT_STICKY_THRESHOLD_PX;
  const jumpLockMs = options.jumpLockMs ?? DEFAULT_JUMP_LOCK_MS;
  const clock = options.now ?? (() => Date.now());

  let pinned = options.initialPinned ?? true;
  let composerExpanded = false;
  let distanceFromBottom = 0;
  let jumpLockedUntilMs = 0;
  const listeners = new Set<ScrollEngineListener>();

  function getSnapshot(nowMs = clock()): ScrollEngineSnapshot {
    const jumpLocked = nowMs < jumpLockedUntilMs;
    return {
      pinned,
      showScrollToBottom: !pinned && !composerExpanded,
      composerExpanded,
      distanceFromBottom,
      jumpLocked,
      jumpLockedUntilMs,
    };
  }

  function emit(nowMs: number): ScrollEngineSnapshot {
    const snap = getSnapshot(nowMs);
    for (const listener of listeners) {
      listener(snap);
    }
    return snap;
  }

  function isJumpLocked(nowMs = clock()): boolean {
    return nowMs < jumpLockedUntilMs;
  }

  function onScroll(metrics: ScrollMetrics, nowMs = clock()): ScrollEngineSnapshot {
    distanceFromBottom = computeDistanceFromBottom(metrics);
    if (nowMs < jumpLockedUntilMs) {
      return emit(nowMs);
    }
    pinned = distanceFromBottom <= stickyThresholdPx;
    return emit(nowMs);
  }

  function onContentGrowth(
    metrics: ScrollMetrics,
    nowMs = clock(),
  ): ContentGrowthResult {
    distanceFromBottom = computeDistanceFromBottom(metrics);
    if (!pinned) {
      return { shouldScrollToBottom: false, targetScrollTop: null };
    }
    const targetScrollTop = Math.max(0, metrics.scrollHeight - metrics.clientHeight);
    distanceFromBottom = 0;
    emit(nowMs);
    return { shouldScrollToBottom: true, targetScrollTop };
  }

  function triggerProgrammaticJump(
    jumpOptions: ProgrammaticJumpOptions = {},
    nowMs = clock(),
  ): ScrollEngineSnapshot {
    const duration = jumpOptions.lockMs ?? jumpLockMs;
    jumpLockedUntilMs = nowMs + duration;
    pinned = jumpOptions.pinToBottom === true;
    return emit(nowMs);
  }

  function scrollToBottom(nowMs = clock()): ScrollEngineSnapshot {
    distanceFromBottom = 0;
    return triggerProgrammaticJump({ pinToBottom: true }, nowMs);
  }

  function resetForBranchSwitch(
    jumpOptions: ProgrammaticJumpOptions = {},
    nowMs = clock(),
  ): ScrollEngineSnapshot {
    distanceFromBottom = 0;
    return triggerProgrammaticJump(jumpOptions, nowMs);
  }

  function setComposerExpanded(
    expanded: boolean,
    nowMs = clock(),
  ): ScrollEngineSnapshot {
    composerExpanded = expanded;
    return emit(nowMs);
  }

  function subscribe(listener: ScrollEngineListener): () => void {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }

  return {
    stickyThresholdPx,
    jumpLockMs,
    getSnapshot,
    isJumpLocked,
    onScroll,
    onContentGrowth,
    triggerProgrammaticJump,
    scrollToBottom,
    resetForBranchSwitch,
    setComposerExpanded,
    subscribe,
  };
}
