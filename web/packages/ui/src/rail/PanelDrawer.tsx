import { useEffect, useRef, type KeyboardEvent, type ReactNode } from 'react';
import type { EscapeChain, WorkbenchEscapeLevel } from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconClose } from '../icons.js';
import { GagPortal } from '../portal.js';

export interface PanelDrawerProps {
  open: boolean;
  panelId: string;
  title: string;
  escapeChain?: EscapeChain<WorkbenchEscapeLevel>;
  restoreFocusRef?: { current: HTMLElement | null };
  onClose: () => void;
  children: ReactNode;
}

/**
 * Modal panel drawer for narrow/short containers (<= 1100px or <= 600px)
 * with Tab focus trap and Escape focus restoration (FUN-123 §3.2.2).
 */
export function PanelDrawer({
  open,
  panelId,
  title,
  escapeChain,
  restoreFocusRef,
  onClose,
  children,
}: PanelDrawerProps) {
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

  function handleKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key !== 'Tab' || !drawerRef.current) {
      return;
    }
    const focusables = drawerRef.current.querySelectorAll<HTMLElement>(
      'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
    );
    if (focusables.length === 0) {
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last?.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first?.focus();
    }
  }

  if (!open) {
    return null;
  }

  return (
    <GagPortal>
      <div className="gag-backdrop" data-panel-drawer-backdrop="true">
        <div
          ref={drawerRef}
          className="gag-root gag-drawer gag-drawer-right"
          role="dialog"
          aria-modal="true"
          aria-label={title}
          data-panel-drawer={panelId}
          onKeyDown={handleKeyDown}
        >
          <div className="gag-card-header">
            <span>{title}</span>
            <button
              type="button"
              className="gag-btn gag-btn-ghost gag-btn-icon"
              aria-label={t('Close')}
              onClick={() => {
                onClose();
                restoreFocusRef?.current?.focus();
              }}
            >
              <IconClose size={16} />
            </button>
          </div>
          <div className="gag-card-body" style={{ flex: '1 1 auto', overflowY: 'auto' }}>
            {children}
          </div>
        </div>
      </div>
    </GagPortal>
  );
}
