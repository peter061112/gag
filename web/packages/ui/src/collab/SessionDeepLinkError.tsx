import { useEffect, useRef } from 'react';
import { useGagT } from '../i18n.js';
import { IconAlert, IconPlus, IconRefresh } from '../icons.js';

export type DeepLinkErrorKind =
  | 'conv-missing'
  | 'conv-failed'
  | 'share-missing'
  | 'share-failed';

export interface SessionDeepLinkErrorProps {
  kind: DeepLinkErrorKind;
  detail?: string;
  onRetry?: () => void;
  onBackToList?: () => void;
  onNewSession?: () => void;
}

/**
 * 4-tier deep-link failure view (`conv-missing`, `conv-failed`, `share-missing`,
 * `share-failed`). Enforces `role="alert"` and `tabIndex={-1}` on its root
 * container and programmatically focuses it immediately on mount / kind change
 * (FUN-148 §3.2 & G-05).
 */
export function SessionDeepLinkError({
  kind,
  detail,
  onRetry,
  onBackToList,
  onNewSession,
}: SessionDeepLinkErrorProps) {
  const t = useGagT();
  const alertRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    alertRef.current?.focus();
  }, [kind]);

  const title = t(`${kind}.title`);
  const description = t(`${kind}.desc`);
  const isRetryable = kind === 'conv-failed' || kind === 'share-failed';
  const showDetail = detail && kind !== 'share-missing';

  return (
    <div
      ref={alertRef}
      className="gag-root gag-deeplink-error"
      role="alert"
      tabIndex={-1}
      data-deeplink-error={kind}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: 'var(--gag-danger)' }}>
        <IconAlert size={20} />
        <h2 style={{ margin: 0, fontSize: 'var(--gag-text-lg)' }}>{title}</h2>
      </div>

      <p style={{ margin: 0, color: 'var(--gag-text-2)' }}>{description}</p>

      {showDetail ? (
        <p
          style={{
            margin: 0,
            fontSize: 'var(--gag-text-xs)',
            color: 'var(--gag-text-3)',
            fontFamily: 'var(--gag-font-mono)',
          }}
        >
          {detail}
        </p>
      ) : null}

      <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
        {isRetryable && onRetry ? (
          <button
            type="button"
            className="gag-btn gag-btn-primary"
            onClick={onRetry}
            data-deeplink-retry="true"
          >
            <IconRefresh size={14} />
            <span>{t('Retry')}</span>
          </button>
        ) : null}

        {onBackToList ? (
          <button
            type="button"
            className="gag-btn"
            onClick={onBackToList}
            data-deeplink-back="true"
          >
            {t('Back to session list')}
          </button>
        ) : null}

        {kind === 'conv-missing' && onNewSession ? (
          <button
            type="button"
            className="gag-btn gag-btn-primary"
            onClick={onNewSession}
            data-deeplink-new-session="true"
          >
            <IconPlus size={14} />
            <span>{t('New session')}</span>
          </button>
        ) : null}
      </div>
    </div>
  );
}
