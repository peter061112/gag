import { useEffect, useMemo, useState } from 'react';
import type { EscapeChain, WorkbenchEscapeLevel } from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconArchive, IconClose } from '../icons.js';
import { GagPortal } from '../portal.js';
import {
  computeAutoArchiveDryRun,
  type AutoArchivePolicy,
  type SessionListItem,
} from './sidebarQuery.js';

export interface AutoArchiveDialogProps {
  open: boolean;
  sessions: readonly SessionListItem[];
  initialPolicy?: AutoArchivePolicy;
  nowMs?: number;
  escapeChain?: EscapeChain<WorkbenchEscapeLevel>;
  onClose: () => void;
  onConfirmArchive: (sessionIds: string[], policy: AutoArchivePolicy) => void | Promise<void>;
}

/**
 * Auto-archive policy modal requiring an explicit read-only Dry-Run preview
 * before confirming batch archival (FUN-123 §2.3.5).
 */
export function AutoArchiveDialog({
  open,
  sessions,
  initialPolicy = { maxActive: 50, inactiveDays: 30 },
  nowMs,
  escapeChain,
  onClose,
  onConfirmArchive,
}: AutoArchiveDialogProps) {
  const t = useGagT();
  const [maxActive, setMaxActive] = useState(initialPolicy.maxActive);
  const [inactiveDays, setInactiveDays] = useState(initialPolicy.inactiveDays);
  const [previewed, setPreviewed] = useState(false);

  const policy = useMemo<AutoArchivePolicy>(
    () => ({ maxActive, inactiveDays }),
    [maxActive, inactiveDays],
  );

  const dryRun = useMemo(
    () => computeAutoArchiveDryRun(sessions, policy, nowMs),
    [sessions, policy, nowMs],
  );

  useEffect(() => {
    if (!open || !escapeChain) {
      return;
    }
    return escapeChain.register('dialog', () => {
      onClose();
      return true;
    });
  }, [open, escapeChain, onClose]);

  if (!open) {
    return null;
  }

  return (
    <GagPortal>
      <div className="gag-backdrop" data-auto-archive-dialog="true">
        <div
          className="gag-dialog"
          role="dialog"
          aria-modal="true"
          aria-label={t('Auto archive')}
        >
          <div className="gag-card-header">
            <span>
              <IconArchive size={14} /> {t('Auto archive')}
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

          <div className="gag-card-body">
            <label style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
              <span>{t('Max active sessions')}</span>
              <input
                className="gag-input gag-tabular"
                type="number"
                min={0}
                value={maxActive}
                onChange={(e) => {
                  setMaxActive(Math.max(0, Number(e.target.value) || 0));
                  setPreviewed(false);
                }}
              />
            </label>

            <label style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
              <span>{t('Inactive days threshold')}</span>
              <input
                className="gag-input gag-tabular"
                type="number"
                min={0}
                value={inactiveDays}
                onChange={(e) => {
                  setInactiveDays(Math.max(0, Number(e.target.value) || 0));
                  setPreviewed(false);
                }}
              />
            </label>

            <div>
              <button
                type="button"
                className="gag-btn"
                onClick={() => setPreviewed(true)}
                data-dry-run-trigger="true"
              >
                {t('Preview dry run')}
              </button>
            </div>

            {previewed ? (
              <div
                className="gag-card"
                data-dry-run-preview="true"
                data-dry-run-count={dryRun.count}
              >
                <div className="gag-card-header gag-tabular">
                  {t('Dry run preview: {{count}} sessions will be archived', {
                    count: dryRun.count,
                  })}
                </div>
                <div
                  className="gag-card-body"
                  style={{ maxHeight: '180px', overflowY: 'auto' }}
                >
                  {dryRun.candidates.length === 0 ? (
                    <span>{t('No matching sessions')}</span>
                  ) : (
                    dryRun.candidates.map((item) => (
                      <div key={item.id} data-dry-run-item={item.id}>
                        {item.title}
                      </div>
                    ))
                  )}
                </div>
              </div>
            ) : null}

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
              <button type="button" className="gag-btn" onClick={onClose}>
                {t('Cancel')}
              </button>
              <button
                type="button"
                className="gag-btn gag-btn-primary"
                disabled={!previewed || dryRun.count === 0}
                data-confirm-auto-archive="true"
                onClick={() => {
                  onConfirmArchive(
                    dryRun.candidates.map((c) => c.id),
                    policy,
                  );
                  onClose();
                }}
              >
                {t('Confirm archive')}
              </button>
            </div>
          </div>
        </div>
      </div>
    </GagPortal>
  );
}
