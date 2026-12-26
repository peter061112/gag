import { useEffect, useState, type FormEvent } from 'react';
import type {
  CircuitBreakerStatus,
  StreamConnectionStatus,
} from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconAlert, IconRefresh, IconShield } from '../icons.js';

export interface InlineReloginCredentials {
  username: string;
  password: string;
}

export interface ConnectionStatusBannerProps {
  connectionStatus: StreamConnectionStatus;
  nextRetryAtMs?: number | null;
  nowMs?: number;
  circuitBreakerStatus?: CircuitBreakerStatus | null;
  appVersionChanged?: boolean;
  latestAppVersion?: string | null;
  chunkLoadError?: boolean;
  preservedDraft?: string;
  onRetryNow?: () => void;
  onRelogin?: (credentials?: InlineReloginCredentials) => void | Promise<void>;
  onRefreshApp?: () => void;
  showInlineLoginForm?: boolean;
}

export function computeReconnectSeconds(
  nextRetryAtMs: number | null | undefined,
  nowMs: number,
): number {
  if (!nextRetryAtMs || nextRetryAtMs <= nowMs) {
    return 0;
  }
  return Math.max(1, Math.ceil((nextRetryAtMs - nowMs) / 1000));
}

/**
 * Non-blocking connection, authentication (401 draft-preserving inline relogin),
 * and X-App-Version / chunk drift status banner (FUN-122 §3.1.1).
 */
export function ConnectionStatusBanner({
  connectionStatus,
  nextRetryAtMs = null,
  nowMs,
  circuitBreakerStatus = null,
  appVersionChanged = false,
  latestAppVersion = null,
  chunkLoadError = false,
  preservedDraft = '',
  onRetryNow,
  onRelogin,
  onRefreshApp,
  showInlineLoginForm = false,
}: ConnectionStatusBannerProps) {
  const t = useGagT();
  const [tickNow, setTickNow] = useState<number>(() => nowMs ?? Date.now());
  const [loginExpanded, setLoginExpanded] = useState<boolean>(showInlineLoginForm);
  const [username, setUsername] = useState<string>('');
  const [password, setPassword] = useState<string>('');

  useEffect(() => {
    if (nowMs !== undefined) {
      setTickNow(nowMs);
      return;
    }
    if (connectionStatus !== 'reconnecting' || !nextRetryAtMs) {
      return;
    }
    const timer = setInterval(() => {
      setTickNow(Date.now());
    }, 500);
    return () => clearInterval(timer);
  }, [connectionStatus, nextRetryAtMs, nowMs]);

  const effectiveNow = nowMs ?? tickNow;
  const seconds = computeReconnectSeconds(nextRetryAtMs, effectiveNow);

  const showOffline = connectionStatus === 'offline';
  const showReconnecting = connectionStatus === 'reconnecting';
  const showAuth401 =
    connectionStatus === 'circuit_open' && circuitBreakerStatus === 401;
  const showForbidden403 =
    connectionStatus === 'circuit_open' && circuitBreakerStatus === 403;
  const showNotFound404 =
    connectionStatus === 'circuit_open' && circuitBreakerStatus === 404;
  const showUpgrade = appVersionChanged || chunkLoadError;

  if (
    !showOffline &&
    !showReconnecting &&
    !showAuth401 &&
    !showForbidden403 &&
    !showNotFound404 &&
    !showUpgrade
  ) {
    return null;
  }

  function handleLoginSubmit(event: FormEvent) {
    event.preventDefault();
    onRelogin?.({ username, password });
  }

  return (
    <div data-connection-banner-group="true">
      {showOffline ? (
        <div className="gag-banner gag-banner-warning" role="status" data-banner-kind="offline">
          <span>
            <IconAlert size={14} /> {t('Network offline')}
          </span>
          {onRetryNow ? (
            <button type="button" className="gag-btn gag-btn-sm" onClick={onRetryNow}>
              <IconRefresh size={12} />
              <span>{t('Reconnect now')}</span>
            </button>
          ) : null}
        </div>
      ) : null}

      {showReconnecting ? (
        <div
          className="gag-banner gag-banner-warning"
          role="status"
          aria-live="polite"
          data-banner-kind="reconnecting"
        >
          <span className="gag-tabular">
            <IconAlert size={14} /> {t('Reconnecting in {{seconds}}s', { seconds })}
          </span>
          {onRetryNow ? (
            <button type="button" className="gag-btn gag-btn-sm" onClick={onRetryNow}>
              <IconRefresh size={12} />
              <span>{t('Reconnect now')}</span>
            </button>
          ) : null}
        </div>
      ) : null}

      {showAuth401 ? (
        <div
          className="gag-banner gag-banner-danger"
          role="alert"
          data-banner-kind="auth-401"
          data-draft-preserved={preservedDraft.length > 0 ? 'true' : 'false'}
        >
          <div>
            <span>
              <IconShield size={14} /> {t('Session expired')}
            </span>
            {loginExpanded ? (
              <form
                onSubmit={handleLoginSubmit}
                data-inline-relogin-form="true"
                style={{ display: 'flex', gap: '8px', marginTop: '8px' }}
              >
                <input
                  className="gag-input"
                  type="text"
                  name="username"
                  aria-label="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoComplete="username"
                />
                <input
                  className="gag-input"
                  type="password"
                  name="password"
                  aria-label="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                />
                <button type="submit" className="gag-btn gag-btn-primary gag-btn-sm">
                  {t('Sign in again')}
                </button>
              </form>
            ) : null}
          </div>
          {!loginExpanded ? (
            <button
              type="button"
              className="gag-btn gag-btn-primary gag-btn-sm"
              onClick={() => {
                if (onRelogin && !showInlineLoginForm) {
                  setLoginExpanded(true);
                  onRelogin();
                } else {
                  setLoginExpanded(true);
                }
              }}
            >
              {t('Sign in again')}
            </button>
          ) : null}
        </div>
      ) : null}

      {showForbidden403 ? (
        <div className="gag-banner gag-banner-danger" role="alert" data-banner-kind="auth-403">
          <span>
            <IconShield size={14} /> {t('Access forbidden')}
          </span>
        </div>
      ) : null}

      {showNotFound404 ? (
        <div className="gag-banner gag-banner-warning" role="alert" data-banner-kind="not-found-404">
          <span>
            <IconAlert size={14} /> {t('Session not found')}
          </span>
        </div>
      ) : null}

      {showUpgrade ? (
        <div
          className="gag-banner gag-banner-info"
          role="status"
          aria-live="polite"
          data-banner-kind="app-version"
          data-latest-version={latestAppVersion ?? ''}
        >
          <span>
            {t('New version available')}
            {latestAppVersion ? ` (${latestAppVersion})` : ''}
          </span>
          <button
            type="button"
            className="gag-btn gag-btn-sm"
            onClick={() => {
              if (onRefreshApp) {
                onRefreshApp();
              } else if (typeof window !== 'undefined') {
                window.location.reload();
              }
            }}
          >
            <IconRefresh size={12} />
            <span>{t('Refresh now')}</span>
          </button>
        </div>
      ) : null}
    </div>
  );
}
