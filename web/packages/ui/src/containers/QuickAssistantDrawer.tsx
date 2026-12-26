import { useEffect, useRef, type ReactNode } from 'react';
import type { EscapeChain, WorkbenchEscapeLevel } from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconClose } from '../icons.js';
import { GagPortal } from '../portal.js';

export interface QuickAssistantContext {
  entityId?: string;
  entityType?: string;
  route?: string;
  summary?: string;
}

export interface QuickAssistantDrawerProps {
  open: boolean;
  title?: string;
  context?: QuickAssistantContext;
  escapeChain?: EscapeChain<WorkbenchEscapeLevel>;
  onClose: () => void;
  restoreFocusRef?: { current: HTMLElement | null };
  transcript?: ReactNode;
  composer?: ReactNode;
  headerActions?: ReactNode;
}

/**
 * Slide-over assistant drawer sharing the same streamClient and escapeChain
 * with optional page context injection (FUN-122 §2.1.2).
 */
export function QuickAssistantDrawer({
  open,
  title,
  context,
  escapeChain,
  onClose,
  restoreFocusRef,
  transcript,
  composer,
  headerActions,
}: QuickAssistantDrawerProps) {
  const t = useGagT();
  const drawerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open || !escapeChain) {
      return;
    }
    return escapeChain.register(
      'drawer',
      () => {
        onClose();
        return true;
      },
      {
        restoreFocus: () => restoreFocusRef?.current?.focus(),
      },
    );
  }, [open, escapeChain, onClose, restoreFocusRef]);

  if (!open) {
    return null;
  }

  return (
    <GagPortal>
      <div
        className="gag-root gag-drawer gag-drawer-right"
        ref={drawerRef}
        role="dialog"
        aria-modal="true"
        aria-label={title ?? t('Quick Assistant')}
        data-quick-assistant-drawer="true"
      >
        <div className="gag-card-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <span>{title ?? t('Quick Assistant')}</span>
            {context?.entityType && context?.entityId ? (
              <span className="gag-badge">
                {context.entityType}: {context.entityId}
              </span>
            ) : null}
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
            {headerActions}
            <button
              type="button"
              className="gag-btn gag-btn-ghost gag-btn-icon"
              aria-label={t('Close')}
              onClick={onClose}
            >
              <IconClose size={16} />
            </button>
          </div>
        </div>

        {context?.summary ? (
          <div className="gag-banner" data-drawer-context-summary="true">
            <span>{context.summary}</span>
          </div>
        ) : null}

        <div
          className="gag-transcript-scroll"
          role="log"
          aria-live="polite"
          aria-label={t('Conversation transcript')}
        >
          {transcript}
        </div>

        {composer ? <div style={{ padding: '12px' }}>{composer}</div> : null}
      </div>
    </GagPortal>
  );
}
