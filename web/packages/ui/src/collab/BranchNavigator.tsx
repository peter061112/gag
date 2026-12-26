import { useEffect } from 'react';
import { useGagT } from '../i18n.js';
import { IconChevronLeft, IconChevronRight } from '../icons.js';

export interface BranchNavigatorProps {
  currentIndex: number; // 0-based
  total: number;
  prevId: string | null;
  nextId: string | null;
  enableKeyboardShortcuts?: boolean;
  onSelectBranch: (targetNodeId: string) => void;
}

/**
 * Compact `< 1 / 3 >` sibling branch navigator with `Alt+[` / `Alt+]` shortcuts
 * and strict boundary disabling without wrap-around (FUN-148 §2.1.3).
 */
export function BranchNavigator({
  currentIndex,
  total,
  prevId,
  nextId,
  enableKeyboardShortcuts = true,
  onSelectBranch,
}: BranchNavigatorProps) {
  const t = useGagT();

  useEffect(() => {
    if (!enableKeyboardShortcuts || typeof window === 'undefined' || total <= 1) {
      return;
    }
    const handler = (event: KeyboardEvent) => {
      if (!event.altKey) return;
      if (event.key === '[' && prevId) {
        event.preventDefault();
        onSelectBranch(prevId);
      } else if (event.key === ']' && nextId) {
        event.preventDefault();
        onSelectBranch(nextId);
      }
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, [enableKeyboardShortcuts, total, prevId, nextId, onSelectBranch]);

  if (total <= 1) {
    return null;
  }

  return (
    <div
      data-branch-navigator="true"
      aria-label={`${currentIndex + 1} / ${total}`}
      style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}
    >
      <button
        type="button"
        className="gag-btn gag-btn-ghost gag-btn-sm"
        aria-label={t('Previous branch')}
        disabled={!prevId}
        data-branch-prev="true"
        onClick={() => {
          if (prevId) onSelectBranch(prevId);
        }}
      >
        <IconChevronLeft size={12} />
      </button>
      <span className="gag-tabular" aria-live="polite" data-branch-counter="true">
        {currentIndex + 1} / {total}
      </span>
      <button
        type="button"
        className="gag-btn gag-btn-ghost gag-btn-sm"
        aria-label={t('Next branch')}
        disabled={!nextId}
        data-branch-next="true"
        onClick={() => {
          if (nextId) onSelectBranch(nextId);
        }}
      >
        <IconChevronRight size={12} />
      </button>
    </div>
  );
}
