import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import type { EscapeChain, WorkbenchEscapeLevel } from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconClose } from '../icons.js';
import { GagPortal } from '../portal.js';

export interface ShortcutDefinition {
  id: string;
  key: string;
  mod?: boolean;
  shift?: boolean;
  alt?: boolean;
  descriptionKey: string;
  allowInInput?: boolean;
  handler: () => void;
}

export interface EditableTargetLike {
  tagName?: string;
  isContentEditable?: boolean;
  getAttribute?: (name: string) => string | null;
}

export interface KeyboardEventLike {
  key: string;
  metaKey?: boolean;
  ctrlKey?: boolean;
  shiftKey?: boolean;
  altKey?: boolean;
  isComposing?: boolean;
  keyCode?: number;
  target?: EditableTargetLike | EventTarget | null;
}

export function isEditableTarget(target: KeyboardEventLike['target']): boolean {
  if (!target || typeof target !== 'object') {
    return false;
  }
  const el = target as EditableTargetLike;
  const tag = (el.tagName ?? '').toUpperCase();
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') {
    return true;
  }
  if (el.isContentEditable) {
    return true;
  }
  if (typeof el.getAttribute === 'function' && el.getAttribute('contenteditable') === 'true') {
    return true;
  }
  return false;
}

/**
 * IME & input-focused shortcut safety check (FUN-122 §3.1.2).
 * Single-key shortcuts (such as `?`) are strictly suppressed while composing
 * (`isComposing` or `keyCode === 229`) or focused inside inputs unless
 * `allowInInput: true` is explicitly declared.
 */
export function shouldSuppressShortcut(
  event: KeyboardEventLike,
  shortcut: Pick<ShortcutDefinition, 'allowInInput'>,
): boolean {
  if (event.isComposing === true || event.keyCode === 229) {
    return true;
  }
  if (isEditableTarget(event.target) && !shortcut.allowInInput) {
    return true;
  }
  return false;
}

export function matchesShortcut(
  event: KeyboardEventLike,
  shortcut: Pick<ShortcutDefinition, 'key' | 'mod' | 'shift' | 'alt' | 'allowInInput'>,
): boolean {
  if (shouldSuppressShortcut(event, shortcut)) {
    return false;
  }
  const eventMod = Boolean(event.metaKey || event.ctrlKey);
  if (Boolean(shortcut.mod) !== eventMod) {
    return false;
  }
  if (Boolean(shortcut.alt) !== Boolean(event.altKey)) {
    return false;
  }
  // For '?' key, browsers set shiftKey=true implicitly; only enforce shift when explicitly configured or letter key.
  if (shortcut.key !== '?' && Boolean(shortcut.shift) !== Boolean(event.shiftKey)) {
    return false;
  }
  return event.key.toLowerCase() === shortcut.key.toLowerCase();
}

export function formatShortcutCombo(shortcut: Pick<ShortcutDefinition, 'key' | 'mod' | 'shift' | 'alt'>): string {
  const parts: string[] = [];
  if (shortcut.mod) parts.push('Cmd/Ctrl');
  if (shortcut.alt) parts.push('Alt');
  if (shortcut.shift) parts.push('Shift');
  parts.push(shortcut.key.length === 1 ? shortcut.key.toUpperCase() : shortcut.key);
  return parts.join('+');
}

export interface ShortcutConflict {
  combo: string;
  ids: string[];
}

export function detectShortcutConflicts(
  shortcuts: readonly ShortcutDefinition[],
): ShortcutConflict[] {
  const byCombo = new Map<string, string[]>();
  for (const item of shortcuts) {
    const combo = formatShortcutCombo(item);
    const list = byCombo.get(combo) ?? [];
    list.push(item.id);
    byCombo.set(combo, list);
  }
  const conflicts: ShortcutConflict[] = [];
  for (const [combo, ids] of byCombo) {
    if (ids.length > 1) {
      conflicts.push({ combo, ids });
    }
  }
  return conflicts;
}

export interface ShortcutRegistryContextValue {
  shortcuts: readonly ShortcutDefinition[];
  registerShortcut: (shortcut: ShortcutDefinition) => () => void;
  helpOpen: boolean;
  setHelpOpen: (open: boolean) => void;
}

const ShortcutRegistryContext = createContext<ShortcutRegistryContextValue>({
  shortcuts: [],
  registerShortcut: () => () => undefined,
  helpOpen: false,
  setHelpOpen: () => undefined,
});

export function useShortcutRegistry(): ShortcutRegistryContextValue {
  return useContext(ShortcutRegistryContext);
}

export interface ShortcutRegistryProps {
  escapeChain?: EscapeChain<WorkbenchEscapeLevel>;
  onGlobalSearch?: () => void;
  onToggleSidebar?: () => void;
  onNewSession?: () => void;
  onRestoreChrome?: () => void;
  extraShortcuts?: readonly ShortcutDefinition[];
  initialHelpOpen?: boolean;
  children?: ReactNode;
}

/**
 * Global keyboard shortcut registry, conflict detector, EscapeChain dispatcher,
 * and shortcut help modal (FUN-122 §3.1.2).
 */
export function ShortcutRegistry({
  escapeChain,
  onGlobalSearch,
  onToggleSidebar,
  onNewSession,
  onRestoreChrome,
  extraShortcuts = [],
  initialHelpOpen = false,
  children,
}: ShortcutRegistryProps) {
  const t = useGagT();
  const [dynamicShortcuts, setDynamicShortcuts] = useState<ShortcutDefinition[]>([]);
  const [helpOpen, setHelpOpen] = useState<boolean>(initialHelpOpen);

  const builtInShortcuts = useMemo<ShortcutDefinition[]>(() => {
    const list: ShortcutDefinition[] = [
      {
        id: 'global-search',
        key: 'k',
        mod: true,
        allowInInput: true,
        descriptionKey: 'Global search',
        handler: () => onGlobalSearch?.(),
      },
      {
        id: 'toggle-sidebar',
        key: 'b',
        mod: true,
        allowInInput: true,
        descriptionKey: 'Toggle sidebar',
        handler: () => onToggleSidebar?.(),
      },
      {
        id: 'new-session',
        key: 'o',
        mod: true,
        shift: true,
        allowInInput: true,
        descriptionKey: 'New session',
        handler: () => onNewSession?.(),
      },
      {
        id: 'restore-chrome',
        key: 'Escape',
        shift: true,
        allowInInput: true,
        descriptionKey: 'Restore hidden chrome',
        handler: () => onRestoreChrome?.(),
      },
      {
        id: 'show-shortcuts',
        key: '?',
        allowInInput: false,
        descriptionKey: 'Show shortcuts',
        handler: () => setHelpOpen((prev) => !prev),
      },
    ];
    return list;
  }, [onGlobalSearch, onToggleSidebar, onNewSession, onRestoreChrome]);

  const allShortcuts = useMemo(
    () => [...builtInShortcuts, ...extraShortcuts, ...dynamicShortcuts],
    [builtInShortcuts, extraShortcuts, dynamicShortcuts],
  );

  const registerShortcut = useCallback((shortcut: ShortcutDefinition) => {
    setDynamicShortcuts((prev) => [...prev.filter((s) => s.id !== shortcut.id), shortcut]);
    return () => {
      setDynamicShortcuts((prev) => prev.filter((s) => s.id !== shortcut.id));
    };
  }, []);

  useEffect(() => {
    if (!escapeChain || !helpOpen) {
      return;
    }
    return escapeChain.register('dialog', () => {
      setHelpOpen(false);
      return true;
    });
  }, [escapeChain, helpOpen]);

  useEffect(() => {
    if (typeof window === 'undefined') {
      return;
    }
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !event.shiftKey) {
        if (escapeChain) {
          const result = escapeChain.handleEscape({
            isComposing: event.isComposing,
            keyCode: event.keyCode,
          });
          if (result.consumed) {
            event.preventDefault();
          }
        }
        return;
      }

      for (const shortcut of allShortcuts) {
        if (matchesShortcut(event, shortcut)) {
          event.preventDefault();
          shortcut.handler();
          return;
        }
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [allShortcuts, escapeChain]);

  const ctxValue = useMemo<ShortcutRegistryContextValue>(
    () => ({
      shortcuts: allShortcuts,
      registerShortcut,
      helpOpen,
      setHelpOpen,
    }),
    [allShortcuts, registerShortcut, helpOpen],
  );

  return (
    <ShortcutRegistryContext.Provider value={ctxValue}>
      {children}
      {helpOpen ? (
        <GagPortal>
          <div className="gag-backdrop" data-shortcut-help-backdrop="true">
            <div
              className="gag-dialog"
              role="dialog"
              aria-modal="true"
              aria-label={t('Keyboard shortcuts')}
              data-shortcut-help-dialog="true"
            >
              <div className="gag-card-header">
                <span>{t('Keyboard shortcuts')}</span>
                <button
                  type="button"
                  className="gag-btn gag-btn-ghost gag-btn-icon"
                  aria-label={t('Close')}
                  onClick={() => setHelpOpen(false)}
                >
                  <IconClose size={16} />
                </button>
              </div>
              <div className="gag-card-body">
                {allShortcuts.map((item) => (
                  <div
                    key={item.id}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: '12px',
                    }}
                  >
                    <span>{t(item.descriptionKey)}</span>
                    <kbd className="gag-badge">{formatShortcutCombo(item)}</kbd>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </GagPortal>
      ) : null}
    </ShortcutRegistryContext.Provider>
  );
}
