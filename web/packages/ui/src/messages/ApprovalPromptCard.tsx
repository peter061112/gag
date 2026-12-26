import { useEffect, useState } from 'react';
import type { ApprovalRequestPayload } from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconShield } from '../icons.js';

export type ApprovalItemDecision = 'approve' | 'reject' | 'revoke';

export interface ApprovalExecutionResult {
  itemId: string;
  status: 'success' | 'skipped' | 'failed';
  reason?: string;
}

export interface ApprovalPromptCardProps {
  request: ApprovalRequestPayload;
  nowMs?: number;
  canEdit?: boolean;
  results?: Readonly<Record<string, ApprovalExecutionResult>>;
  onDecideItem?: (requestId: string, itemId: string, decision: ApprovalItemDecision) => void;
  onDecideBatch?: (requestId: string, decision: ApprovalItemDecision) => void;
}

export function computeRemainingTtlSeconds(
  request: Pick<ApprovalRequestPayload, 'ttl_seconds' | 'expires_at'>,
  nowMs: number,
  mountMs: number,
): number {
  if (request.expires_at) {
    const exp = Date.parse(request.expires_at);
    if (!Number.isNaN(exp)) {
      return Math.max(0, Math.ceil((exp - nowMs) / 1000));
    }
  }
  if (request.ttl_seconds !== undefined) {
    const elapsedSec = Math.floor(Math.max(0, nowMs - mountMs) / 1000);
    return Math.max(0, request.ttl_seconds - elapsedSec);
  }
  return 0;
}

/**
 * High-risk operation / deletion approval card with real-time TTL countdown
 * disabling actions at 0, single & batch Approve/Reject/Revoke, and per-item
 * execution result pills (FUN-124 §4.3.2).
 */
export function ApprovalPromptCard({
  request,
  nowMs,
  canEdit = true,
  results = {},
  onDecideItem,
  onDecideBatch,
}: ApprovalPromptCardProps) {
  const t = useGagT();
  const [mountMs] = useState<number>(() => nowMs ?? Date.now());
  const [tickMs, setTickMs] = useState<number>(() => nowMs ?? Date.now());

  const hasTtl = request.ttl_seconds !== undefined || Boolean(request.expires_at);
  const remainingSec = hasTtl
    ? computeRemainingTtlSeconds(request, nowMs ?? tickMs, mountMs)
    : null;
  const expired = remainingSec !== null && remainingSec <= 0;

  useEffect(() => {
    if (nowMs !== undefined || !hasTtl || expired) {
      return;
    }
    const timer = setInterval(() => {
      setTickMs(Date.now());
    }, 1000);
    return () => clearInterval(timer);
  }, [nowMs, hasTtl, expired]);

  const actionsDisabled = !canEdit || expired;
  const items = request.items ?? [];

  return (
    <section
      className="gag-card"
      role="region"
      aria-label={t('Approval required')}
      data-approval-card="true"
      data-request-id={request.request_id}
      data-approval-expired={expired ? 'true' : 'false'}
    >
      <div className="gag-card-header">
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
          <IconShield size={15} />
          <span>{t('Approval required')}</span>
          {request.risk_level ? (
            <span className="gag-badge gag-badge-danger">{request.risk_level}</span>
          ) : null}
        </span>

        {remainingSec !== null ? (
          <span
            className={
              expired
                ? 'gag-badge gag-badge-danger gag-tabular'
                : 'gag-badge gag-badge-warning gag-tabular'
            }
            data-approval-ttl={remainingSec}
          >
            {expired ? t('Approval expired') : `${remainingSec}s`}
          </span>
        ) : null}
      </div>

      <div className="gag-card-body">
        {request.reason ? <div>{request.reason}</div> : null}

        {items.length > 0 ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
            {items.map((item) => {
              const res = results[item.id];
              return (
                <div
                  key={item.id}
                  className="gag-card"
                  style={{ padding: '8px' }}
                  data-approval-item={item.id}
                >
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: '8px',
                    }}
                  >
                    <div>
                      <strong>{item.action}</strong>{' '}
                      {item.resource ? <code>{item.resource}</code> : null}
                      {item.scope ? (
                        <span className="gag-badge" style={{ marginLeft: '6px' }}>
                          {item.scope}
                        </span>
                      ) : null}
                    </div>
                    {res ? (
                      <span
                        className={
                          res.status === 'failed'
                            ? 'gag-badge gag-badge-danger'
                            : res.status === 'success'
                              ? 'gag-badge gag-badge-success'
                              : 'gag-badge'
                        }
                        data-approval-result={res.status}
                      >
                        {res.status}
                        {res.reason ? `: ${res.reason}` : ''}
                      </span>
                    ) : (
                      <div style={{ display: 'flex', gap: '4px' }}>
                        <button
                          type="button"
                          className="gag-btn gag-btn-primary gag-btn-sm"
                          disabled={actionsDisabled}
                          onClick={() =>
                            onDecideItem?.(request.request_id, item.id, 'approve')
                          }
                        >
                          {t('Approve')}
                        </button>
                        <button
                          type="button"
                          className="gag-btn gag-btn-danger gag-btn-sm"
                          disabled={actionsDisabled}
                          onClick={() =>
                            onDecideItem?.(request.request_id, item.id, 'reject')
                          }
                        >
                          {t('Reject')}
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        ) : null}

        <div style={{ display: 'flex', gap: '8px', justifyContent: 'flex-end' }}>
          <button
            type="button"
            className="gag-btn gag-btn-primary gag-btn-sm"
            disabled={actionsDisabled}
            data-approval-approve-all="true"
            onClick={() => onDecideBatch?.(request.request_id, 'approve')}
          >
            {items.length > 1 ? t('Approve all') : t('Approve')}
          </button>
          <button
            type="button"
            className="gag-btn gag-btn-danger gag-btn-sm"
            disabled={actionsDisabled}
            data-approval-reject-all="true"
            onClick={() => onDecideBatch?.(request.request_id, 'reject')}
          >
            {items.length > 1 ? t('Reject all') : t('Reject')}
          </button>
          <button
            type="button"
            className="gag-btn gag-btn-sm"
            disabled={actionsDisabled}
            data-approval-revoke="true"
            onClick={() => onDecideBatch?.(request.request_id, 'revoke')}
          >
            {t('Revoke')}
          </button>
        </div>
      </div>
    </section>
  );
}
