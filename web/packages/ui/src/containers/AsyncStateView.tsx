import type { ReactNode } from 'react';
import { useGagT } from '../i18n.js';
import { IconAlert, IconRefresh } from '../icons.js';

export type AsyncViewStatus = 'loading' | 'data' | 'empty' | 'error' | 'retry';

export interface AsyncStateViewProps {
  status: AsyncViewStatus;
  loadingLabel?: string;
  emptyTitle?: string;
  emptyDescription?: string;
  emptyAction?: ReactNode;
  errorTitle?: string;
  errorMessage?: string;
  onRetry?: () => void;
  retryLabel?: string;
  children?: ReactNode;
  className?: string;
}

/**
 * Five-state renderer enforcing explicit loading / data / empty / error / retry
 * states across all async data surfaces (FUN-122 §3.6).
 */
export function AsyncStateView({
  status,
  loadingLabel,
  emptyTitle,
  emptyDescription,
  emptyAction,
  errorTitle,
  errorMessage,
  onRetry,
  retryLabel,
  children,
  className,
}: AsyncStateViewProps) {
  const t = useGagT();

  if (status === 'loading') {
    return (
      <div
        className={`gag-state-box ${className ?? ''}`.trim()}
        role="status"
        aria-busy="true"
        data-async-state="loading"
      >
        <div className="gag-skeleton-line" aria-hidden="true" />
        <div className="gag-skeleton-line" aria-hidden="true" />
        <span>{loadingLabel ?? t('Loading')}</span>
      </div>
    );
  }

  if (status === 'empty') {
    return (
      <div
        className={`gag-state-box ${className ?? ''}`.trim()}
        data-async-state="empty"
      >
        <strong>{emptyTitle ?? t('No data available')}</strong>
        {emptyDescription ? <p>{emptyDescription}</p> : null}
        {emptyAction}
      </div>
    );
  }

  if (status === 'error' || status === 'retry') {
    return (
      <div
        className={`gag-state-box ${className ?? ''}`.trim()}
        role="alert"
        data-async-state={status}
      >
        <IconAlert size={20} />
        <strong>{errorTitle ?? t('Something went wrong')}</strong>
        {errorMessage ? <p>{errorMessage}</p> : null}
        {onRetry ? (
          <button
            type="button"
            className="gag-btn"
            onClick={onRetry}
            data-retry-action="true"
          >
            <IconRefresh size={14} />
            <span>{retryLabel ?? t('Retry')}</span>
          </button>
        ) : null}
      </div>
    );
  }

  return (
    <div className={className} data-async-state="data">
      {children}
    </div>
  );
}

export interface SkipToContentProps {
  targetId?: string;
  label?: string;
}

/**
 * WCAG 2.1 AA Skip-to-content navigation link (FUN-122 §3.1.5).
 * Visible on first Tab focus and jumps straight to the `<main>` conversation area.
 */
export function SkipToContent({
  targetId = 'gag-main-conversation',
  label,
}: SkipToContentProps) {
  const t = useGagT();
  return (
    <a className="gag-skip-link" href={`#${targetId}`} data-skip-to-content="true">
      {label ?? t('Skip to main conversation')}
    </a>
  );
}
