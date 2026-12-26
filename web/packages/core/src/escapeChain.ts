/**
 * Deterministic 8-level Escape key priority arbitration stack.
 *
 * Default priority order (outermost to innermost):
 *   popover -> modal -> drawer -> approval -> search -> steer -> composer-blur -> idle
 *
 * Each Escape press consumes at most one active handler and restores focus cleanly.
 * Also supports custom/preset priority orders such as WORKBENCH_ESCAPE_LEVELS.
 */

export const ESCAPE_LEVELS = [
  'popover',
  'modal',
  'drawer',
  'approval',
  'search',
  'steer',
  'composer-blur',
  'idle',
] as const;

export type EscapeLevel = (typeof ESCAPE_LEVELS)[number];

export const WORKBENCH_ESCAPE_LEVELS = [
  'fullscreen',
  'dialog',
  'more',
  'menu',
  'drawer',
  'selection',
  'stop',
  'clear',
] as const;

export type WorkbenchEscapeLevel = (typeof WORKBENCH_ESCAPE_LEVELS)[number];

export interface EscapeDispatchContext {
  isComposing?: boolean;
  keyCode?: number;
}

export type EscapeHandler = (context?: EscapeDispatchContext) => boolean | void;

export interface EscapeRegistrationOptions {
  id?: string;
  enabled?: () => boolean;
  restoreFocus?: () => void;
}

export interface EscapeDispatchResult<L extends string = EscapeLevel> {
  consumed: boolean;
  level?: L;
  id?: string;
  reason?: 'ime_composing' | 'unhandled';
}

export interface EscapeChainOptions<L extends string = EscapeLevel> {
  levels?: readonly L[];
}

export interface EscapeChain<L extends string = EscapeLevel> {
  readonly levels: readonly L[];
  register(
    level: L,
    handler: EscapeHandler,
    options?: EscapeRegistrationOptions,
  ): () => void;
  handleEscape(context?: EscapeDispatchContext): EscapeDispatchResult<L>;
  getActiveLevels(): L[];
  size(): number;
  clear(): void;
}

interface EscapeEntry<L extends string> {
  id: string;
  level: L;
  handler: EscapeHandler;
  enabled?: () => boolean;
  restoreFocus?: () => void;
}

export function createEscapeChain<L extends string = EscapeLevel>(
  options: EscapeChainOptions<L> = {},
): EscapeChain<L> {
  const levels = (options.levels ??
    (ESCAPE_LEVELS as unknown as readonly L[])) as readonly L[];
  const buckets = new Map<L, EscapeEntry<L>[]>();
  for (const level of levels) {
    buckets.set(level, []);
  }

  let seq = 0;

  function register(
    level: L,
    handler: EscapeHandler,
    regOptions: EscapeRegistrationOptions = {},
  ): () => void {
    const bucket = buckets.get(level);
    if (!bucket) {
      throw new Error(`Unknown escape priority level: ${level}`);
    }
    seq += 1;
    const entry: EscapeEntry<L> = {
      id: regOptions.id ?? `${level}#${seq}`,
      level,
      handler,
      enabled: regOptions.enabled,
      restoreFocus: regOptions.restoreFocus,
    };
    bucket.push(entry);

    let removed = false;
    return () => {
      if (removed) {
        return;
      }
      removed = true;
      const idx = bucket.indexOf(entry);
      if (idx >= 0) {
        bucket.splice(idx, 1);
      }
    };
  }

  function handleEscape(
    context?: EscapeDispatchContext,
  ): EscapeDispatchResult<L> {
    if (context?.isComposing === true || context?.keyCode === 229) {
      return { consumed: false, reason: 'ime_composing' };
    }

    for (const level of levels) {
      const bucket = buckets.get(level)!;
      // LIFO within the same level so nested overlays close innermost-first.
      for (let i = bucket.length - 1; i >= 0; i -= 1) {
        const entry = bucket[i]!;
        if (entry.enabled && !entry.enabled()) {
          continue;
        }
        const handled = entry.handler(context);
        if (handled !== false) {
          entry.restoreFocus?.();
          return { consumed: true, level, id: entry.id };
        }
      }
    }

    return { consumed: false, reason: 'unhandled' };
  }

  function getActiveLevels(): L[] {
    const active: L[] = [];
    for (const level of levels) {
      const bucket = buckets.get(level)!;
      if (bucket.some((entry) => !entry.enabled || entry.enabled())) {
        active.push(level);
      }
    }
    return active;
  }

  function size(): number {
    let total = 0;
    for (const bucket of buckets.values()) {
      total += bucket.length;
    }
    return total;
  }

  function clear(): void {
    for (const bucket of buckets.values()) {
      bucket.length = 0;
    }
  }

  return {
    levels,
    register,
    handleEscape,
    getActiveLevels,
    size,
    clear,
  };
}
