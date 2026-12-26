import { useEffect, useState } from 'react';
import {
  validateUrl,
  type EscapeChain,
  type UrlGuardOptions,
  type WorkbenchEscapeLevel,
} from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import {
  IconArchive,
  IconCheck,
  IconClose,
  IconCopy,
  IconDownload,
  IconShare,
  IconShield,
} from '../icons.js';
import { GagPortal } from '../portal.js';
import { COPY_FEEDBACK_MS } from '../rail/ArtifactCards.js';
import {
  exportConversationJSON,
  exportConversationMarkdown,
  type DagEntryNode,
  type SessionExportMeta,
} from './dagLayout.js';

export type ShareLifecycleState =
  | 'unshared'
  | 'creating'
  | 'shared'
  | 'revoking'
  | 'revoked';

/**
 * Pure finite-state transition helper ensuring idempotent revocation:
 * calling revoke from `shared`, `revoking`, or `revoked` safely converges
 * to `revoked` without throwing or producing UI errors (FUN-148 §3.1).
 */
export function transitionShareState(
  current: ShareLifecycleState,
  action: 'create_start' | 'create_ok' | 'revoke_start' | 'revoke_ok' | 'reset',
): ShareLifecycleState {
  switch (action) {
    case 'create_start':
      return 'creating';
    case 'create_ok':
      return 'shared';
    case 'revoke_start':
      return current === 'revoked' ? 'revoked' : 'revoking';
    case 'revoke_ok':
      return 'revoked';
    case 'reset':
      return 'unshared';
  }
}

export interface ReadOnlyShareBannerProps {
  title: string;
  snapshotTime?: string;
  onForkSnapshot?: () => void;
}

/**
 * Fixed top banner displayed when viewing a shared read-only snapshot (FUN-148 §3.1.2).
 */
export function ReadOnlyShareBanner({
  title,
  snapshotTime,
  onForkSnapshot,
}: ReadOnlyShareBannerProps) {
  const t = useGagT();
  return (
    <div
      className="gag-banner gag-banner-info"
      role="status"
      data-readonly-share-banner="true"
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
        <span className="gag-badge gag-badge-info">
          <IconShare size={12} /> {t('Read-only shared snapshot')}
        </span>
        <strong>{title}</strong>
        {snapshotTime ? (
          <span className="gag-tabular" style={{ fontSize: 'var(--gag-text-xs)' }}>
            {snapshotTime}
          </span>
        ) : null}
      </div>
      {onForkSnapshot ? (
        <button
          type="button"
          className="gag-btn gag-btn-primary gag-btn-sm"
          onClick={onForkSnapshot}
        >
          {t('Fork as new session')}
        </button>
      ) : null}
    </div>
  );
}

export interface ShareSessionDialogProps {
  open: boolean;
  initialState?: ShareLifecycleState;
  initialShareUrl?: string | null;
  urlGuardOptions?: UrlGuardOptions;
  escapeChain?: EscapeChain<WorkbenchEscapeLevel>;
  onCreateShare: () => Promise<string> | string;
  onRevokeShare: () => Promise<void> | void;
  onClose: () => void;
}

export function ShareSessionDialog({
  open,
  initialState = 'unshared',
  initialShareUrl = null,
  urlGuardOptions,
  escapeChain,
  onCreateShare,
  onRevokeShare,
  onClose,
}: ShareSessionDialogProps) {
  const t = useGagT();
  const [state, setState] = useState<ShareLifecycleState>(initialState);
  const [shareUrl, setShareUrl] = useState<string | null>(initialShareUrl);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open || !escapeChain) return;
    return escapeChain.register('dialog', () => {
      onClose();
      return true;
    });
  }, [open, escapeChain, onClose]);

  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), COPY_FEEDBACK_MS);
    return () => clearTimeout(timer);
  }, [copied]);

  if (!open) return null;

  const validated = shareUrl ? validateUrl(shareUrl, urlGuardOptions) : null;
  const safeShareUrl = validated && validated.ok ? validated.sanitizedUrl : null;

  async function handleCreate() {
    setState((s) => transitionShareState(s, 'create_start'));
    const url = await onCreateShare();
    const check = validateUrl(url, urlGuardOptions);
    setShareUrl(check.ok ? check.sanitizedUrl : null);
    setState((s) => transitionShareState(s, 'create_ok'));
  }

  async function handleRevoke() {
    // Idempotent revoke: already revoked safely stays revoked without error.
    if (state === 'revoked') {
      return;
    }
    setState((s) => transitionShareState(s, 'revoke_start'));
    await onRevokeShare();
    setShareUrl(null);
    setState((s) => transitionShareState(s, 'revoke_ok'));
  }

  return (
    <GagPortal>
      <div className="gag-backdrop" data-share-session-dialog="true" data-share-state={state}>
        <div
          className="gag-dialog"
          role="dialog"
          aria-modal="true"
          aria-label={t('Share session')}
        >
          <div className="gag-card-header">
            <span>
              <IconShare size={14} /> {t('Share session')}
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
            {state === 'shared' && safeShareUrl ? (
              <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                <input
                  className="gag-input"
                  type="text"
                  readOnly
                  aria-label={t('Share session')}
                  value={safeShareUrl}
                />
                <button
                  type="button"
                  className="gag-btn gag-btn-sm"
                  onClick={() => {
                    if (typeof navigator !== 'undefined' && navigator.clipboard) {
                      void navigator.clipboard.writeText(safeShareUrl);
                    }
                    setCopied(true);
                  }}
                >
                  {copied ? <IconCheck size={12} /> : <IconCopy size={12} />}
                  <span>{copied ? t('Copied') : t('Copy share link')}</span>
                </button>
              </div>
            ) : null}

            {state === 'revoked' ? (
              <div className="gag-banner gag-banner-info" role="status">
                <span>{t('Share revoked')}</span>
              </div>
            ) : null}

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
              {state === 'unshared' || state === 'revoked' ? (
                <button
                  type="button"
                  className="gag-btn gag-btn-primary"
                  onClick={() => void handleCreate()}
                >
                  {t('Create share link')}
                </button>
              ) : null}
              {state === 'shared' || state === 'revoking' ? (
                <button
                  type="button"
                  className="gag-btn gag-btn-danger"
                  disabled={state === 'revoking'}
                  onClick={() => void handleRevoke()}
                >
                  {t('Revoke share link')}
                </button>
              ) : null}
            </div>
          </div>
        </div>
      </div>
    </GagPortal>
  );
}

export interface ArchiveLockBannerProps {
  canEdit?: boolean;
  onRestore?: () => void;
}

export function ArchiveLockBanner({
  canEdit = true,
  onRestore,
}: ArchiveLockBannerProps) {
  const t = useGagT();
  return (
    <div
      className="gag-banner gag-banner-warning"
      role="status"
      data-archive-lock-banner="true"
    >
      <span>
        <IconArchive size={14} /> {t('Archived read-only banner')}
      </span>
      {canEdit && onRestore ? (
        <button
          type="button"
          className="gag-btn gag-btn-primary gag-btn-sm"
          data-restore-archived-session="true"
          onClick={onRestore}
        >
          {t('Restore session')}
        </button>
      ) : null}
    </div>
  );
}

export function ReadOnlyPermissionBanner() {
  const t = useGagT();
  return (
    <div
      className="gag-banner"
      role="status"
      data-readonly-permission-banner="true"
    >
      <span>
        <IconShield size={14} /> {t('Read-only permission notice')}
      </span>
    </div>
  );
}

export function OtherTabStreamingBanner() {
  const t = useGagT();
  return (
    <div
      className="gag-banner gag-banner-info"
      role="status"
      data-other-tab-streaming="true"
    >
      <span className="gag-dot gag-dot-live" />
      <span>{t('Running in another tab')}</span>
    </div>
  );
}

export interface ExportSessionDialogProps {
  open: boolean;
  meta: SessionExportMeta;
  nodes: readonly DagEntryNode[];
  headId: string | null;
  escapeChain?: EscapeChain<WorkbenchEscapeLevel>;
  onExport?: (format: 'md' | 'json', content: string) => void;
  onClose: () => void;
}

export function ExportSessionDialog({
  open,
  meta,
  nodes,
  headId,
  escapeChain,
  onExport,
  onClose,
}: ExportSessionDialogProps) {
  const t = useGagT();
  const [includeThinking, setIncludeThinking] = useState(true);
  const [includeToolSteps, setIncludeToolSteps] = useState(true);

  useEffect(() => {
    if (!open || !escapeChain) return;
    return escapeChain.register('dialog', () => {
      onClose();
      return true;
    });
  }, [open, escapeChain, onClose]);

  if (!open) return null;

  function triggerExport(format: 'md' | 'json') {
    const content =
      format === 'md'
        ? exportConversationMarkdown(meta, nodes, headId, {
            includeThinking,
            includeToolSteps,
          })
        : exportConversationJSON(meta, nodes, headId);
    onExport?.(format, content);
  }

  return (
    <GagPortal>
      <div className="gag-backdrop" data-export-session-dialog="true">
        <div
          className="gag-dialog"
          role="dialog"
          aria-modal="true"
          aria-label={t('Export conversation')}
        >
          <div className="gag-card-header">
            <span>
              <IconDownload size={14} /> {t('Export conversation')}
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
            <label style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <input
                type="checkbox"
                checked={includeThinking}
                onChange={(e) => setIncludeThinking(e.target.checked)}
              />
              <span>{t('Include thinking')}</span>
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <input
                type="checkbox"
                checked={includeToolSteps}
                onChange={(e) => setIncludeToolSteps(e.target.checked)}
              />
              <span>{t('Include tool steps')}</span>
            </label>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
              <button
                type="button"
                className="gag-btn"
                onClick={() => triggerExport('md')}
              >
                {t('Export Markdown')}
              </button>
              <button
                type="button"
                className="gag-btn gag-btn-primary"
                onClick={() => triggerExport('json')}
              >
                {t('Export JSON DAG')}
              </button>
            </div>
          </div>
        </div>
      </div>
    </GagPortal>
  );
}
