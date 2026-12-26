import { useEffect, useState } from 'react';
import type { EscapeChain, WorkbenchEscapeLevel } from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconCheck, IconClose, IconCopy, IconRefresh, IconShield } from '../icons.js';
import { GagPortal } from '../portal.js';
import { COPY_FEEDBACK_MS } from '../rail/ArtifactCards.js';

export interface McpServerStatus {
  id: string;
  name: string;
  status: 'online' | 'reconnecting' | 'error';
  toolCount: number;
  endpoint?: string;
}

export interface McpConnectDialogProps {
  open: boolean;
  servers: readonly McpServerStatus[];
  clientConfigSnippet: string;
  canEdit?: boolean;
  escapeChain?: EscapeChain<WorkbenchEscapeLevel>;
  onRotateKey?: () => Promise<string> | string;
  onRevokeKey?: () => Promise<void> | void;
  onClose: () => void;
}

/**
 * MCP server health & connection modal supporting 1.8s config copy feedback,
 * one-time key rotation reveal, and 2-step key revocation confirmation (FUN-124 §2.3.2).
 */
export function McpConnectDialog({
  open,
  servers,
  clientConfigSnippet,
  canEdit = true,
  escapeChain,
  onRotateKey,
  onRevokeKey,
  onClose,
}: McpConnectDialogProps) {
  const t = useGagT();
  const [copied, setCopied] = useState(false);
  const [oneTimeKey, setOneTimeKey] = useState<string | null>(null);
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  const [revoked, setRevoked] = useState(false);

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

  if (!open) {
    return null;
  }

  async function handleRotate() {
    if (!canEdit || !onRotateKey) return;
    const next = await onRotateKey();
    setOneTimeKey(next);
    setRevoked(false);
  }

  async function handleConfirmRevoke() {
    if (!canEdit || !onRevokeKey) return;
    await onRevokeKey();
    setConfirmRevoke(false);
    setOneTimeKey(null);
    setRevoked(true);
  }

  return (
    <GagPortal>
      <div className="gag-backdrop" data-mcp-connect-dialog="true">
        <div
          className="gag-dialog"
          role="dialog"
          aria-modal="true"
          aria-label={t('MCP connections')}
        >
          <div className="gag-card-header">
            <span>
              <IconShield size={14} /> {t('MCP connections')}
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
            <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
              {servers.map((srv) => (
                <div
                  key={srv.id}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                  }}
                  data-mcp-server={srv.id}
                >
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
                    <span
                      className={
                        srv.status === 'online'
                          ? 'gag-dot gag-dot-live'
                          : srv.status === 'error'
                            ? 'gag-dot gag-dot-danger'
                            : 'gag-dot gag-dot-warning'
                      }
                    />
                    <span>{srv.name}</span>
                  </span>
                  <span className="gag-badge gag-tabular">
                    {srv.toolCount} {t('Tools')}
                  </span>
                </div>
              ))}
            </div>

            <div className="gag-code-block">
              <div className="gag-code-block-header">
                <span>MCP JSON</span>
                <button
                  type="button"
                  className="gag-btn gag-btn-sm"
                  data-copy-mcp-config="true"
                  onClick={() => {
                    if (typeof navigator !== 'undefined' && navigator.clipboard) {
                      void navigator.clipboard.writeText(clientConfigSnippet);
                    }
                    setCopied(true);
                  }}
                >
                  {copied ? <IconCheck size={12} /> : <IconCopy size={12} />}
                  <span>{copied ? t('Copied') : t('Copy client config')}</span>
                </button>
              </div>
              <pre>{clientConfigSnippet}</pre>
            </div>

            {oneTimeKey ? (
              <div className="gag-banner gag-banner-warning" data-one-time-key="true">
                <div>
                  <div>{t('One-time secret notice')}</div>
                  <code style={{ fontFamily: 'var(--gag-font-mono)' }}>{oneTimeKey}</code>
                </div>
              </div>
            ) : null}

            {revoked ? (
              <div className="gag-banner gag-banner-info" role="status" data-mcp-revoked="true">
                <span>{t('Revoke key')}: OK</span>
              </div>
            ) : null}

            {confirmRevoke ? (
              <div className="gag-banner gag-banner-danger" role="alert" data-confirm-revoke-bar="true">
                <span>{t('Confirm revoke key')}</span>
                <div style={{ display: 'flex', gap: '6px' }}>
                  <button
                    type="button"
                    className="gag-btn gag-btn-sm"
                    onClick={() => setConfirmRevoke(false)}
                  >
                    {t('Cancel')}
                  </button>
                  <button
                    type="button"
                    className="gag-btn gag-btn-danger gag-btn-sm"
                    data-confirm-revoke-submit="true"
                    onClick={() => void handleConfirmRevoke()}
                  >
                    {t('Confirm')}
                  </button>
                </div>
              </div>
            ) : null}

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
              {onRotateKey ? (
                <button
                  type="button"
                  className="gag-btn"
                  disabled={!canEdit}
                  data-rotate-mcp-key="true"
                  onClick={() => void handleRotate()}
                >
                  <IconRefresh size={14} />
                  <span>{t('Rotate key')}</span>
                </button>
              ) : null}
              {onRevokeKey ? (
                <button
                  type="button"
                  className="gag-btn gag-btn-danger"
                  disabled={!canEdit}
                  data-revoke-mcp-key="true"
                  onClick={() => setConfirmRevoke(true)}
                >
                  {t('Revoke key')}
                </button>
              ) : null}
            </div>
          </div>
        </div>
      </div>
    </GagPortal>
  );
}
