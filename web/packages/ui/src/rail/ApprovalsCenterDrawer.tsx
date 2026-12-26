import { useEffect } from 'react';
import type {
  ApprovalRequestPayload,
  EscapeChain,
  WorkbenchEscapeLevel,
} from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconClose, IconShield } from '../icons.js';
import { GagPortal } from '../portal.js';

export interface CrossSessionApprovalEntry {
  sessionId: string;
  sessionTitle: string;
  request: ApprovalRequestPayload;
}

export interface ApprovalsCenterDrawerProps {
  open: boolean;
  entries: readonly CrossSessionApprovalEntry[];
  canEdit?: boolean;
  escapeChain?: EscapeChain<WorkbenchEscapeLevel>;
  onJumpToSession?: (sessionId: string) => void;
  onApprove?: (sessionId: string, requestId: string) => void;
  onReject?: (sessionId: string, requestId: string) => void;
  onClose: () => void;
}

/**
 * Cross-session pending approvals aggregator drawer (FUN-123 §3.3.4).
 */
export function ApprovalsCenterDrawer({
  open,
  entries,
  canEdit = true,
  escapeChain,
  onJumpToSession,
  onApprove,
  onReject,
  onClose,
}: ApprovalsCenterDrawerProps) {
  const t = useGagT();

  useEffect(() => {
    if (!open || !escapeChain) return;
    return escapeChain.register('drawer', () => {
      onClose();
      return true;
    });
  }, [open, escapeChain, onClose]);

  if (!open) {
    return null;
  }

  return (
    <GagPortal>
      <div className="gag-backdrop" data-approvals-center-drawer="true">
        <div
          className="gag-root gag-drawer gag-drawer-right"
          role="dialog"
          aria-modal="true"
          aria-label={t('Approvals')}
        >
          <div className="gag-card-header">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
              <IconShield size={16} />
              <span>{t('Approvals')}</span>
              <span className="gag-badge gag-badge-warning gag-tabular">
                {entries.length}
              </span>
            </span>
            <button
              type="button"
              className="gag-btn gag-btn-ghost gag-btn-icon"
              aria-label={t('Close')}
              onClick={onClose}
            >
              <IconClose size={16} />
            </button>
          </div>

          <div className="gag-card-body" style={{ flex: '1 1 auto', overflowY: 'auto' }}>
            {entries.length === 0 ? (
              <div className="gag-state-box">{t('No pending approvals')}</div>
            ) : (
              entries.map((entry) => (
                <div
                  key={`${entry.sessionId}:${entry.request.request_id}`}
                  className="gag-card"
                  data-approval-entry={entry.request.request_id}
                >
                  <div className="gag-card-header">
                    <span>{entry.sessionTitle}</span>
                    {entry.request.risk_level ? (
                      <span className="gag-badge gag-badge-warning">
                        {entry.request.risk_level}
                      </span>
                    ) : null}
                  </div>
                  <div className="gag-card-body">
                    <div>{entry.request.reason ?? entry.request.tool_name}</div>
                    <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                      <button
                        type="button"
                        className="gag-btn gag-btn-sm"
                        onClick={() => onJumpToSession?.(entry.sessionId)}
                      >
                        {t('Jump to session')}
                      </button>
                      <button
                        type="button"
                        className="gag-btn gag-btn-primary gag-btn-sm"
                        disabled={!canEdit}
                        onClick={() =>
                          onApprove?.(entry.sessionId, entry.request.request_id)
                        }
                      >
                        {t('Approve')}
                      </button>
                      <button
                        type="button"
                        className="gag-btn gag-btn-danger gag-btn-sm"
                        disabled={!canEdit}
                        onClick={() =>
                          onReject?.(entry.sessionId, entry.request.request_id)
                        }
                      >
                        {t('Reject')}
                      </button>
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </GagPortal>
  );
}
