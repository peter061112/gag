import type { ReactNode } from 'react';
import { useGagT } from '../i18n.js';
import { IconClose } from '../icons.js';

export const DESKTOP_STACK_MIN_WIDTH = 1100;
export const DESKTOP_STACK_MIN_HEIGHT = 600;
export const FLOATING_STACK_WIDTH_PX = 328;
export const TRANSCRIPT_WIDTH_WITH_STACK_PX = 740;
export const TRANSCRIPT_WIDTH_EXPANDED_PX = 960;

/**
 * Exact viewport/container breakpoint per FUN-123 §3.2 & G-03:
 * Desktop FloatingCardStack activates strictly when width > 1100px AND height > 600px.
 */
export function shouldUseDesktopStack(
  containerWidth: number,
  containerHeight: number,
): boolean {
  return (
    containerWidth > DESKTOP_STACK_MIN_WIDTH &&
    containerHeight > DESKTOP_STACK_MIN_HEIGHT
  );
}

export function computeTranscriptMaxWidth(stackOpen: boolean): number {
  return stackOpen ? TRANSCRIPT_WIDTH_WITH_STACK_PX : TRANSCRIPT_WIDTH_EXPANDED_PX;
}

export interface FloatingStackPanel {
  id: string;
  title: string;
  content: ReactNode;
}

export interface FloatingCardStackProps {
  panels: readonly FloatingStackPanel[];
  onClosePanel?: (panelId: string) => void;
}

/**
 * 328px desktop multi-card stack for open right-rail panels (FUN-123 §3.2.1).
 */
export function FloatingCardStack({
  panels,
  onClosePanel,
}: FloatingCardStackProps) {
  const t = useGagT();
  if (panels.length === 0) {
    return null;
  }

  return (
    <aside
      className="gag-floating-stack"
      data-floating-card-stack="true"
      data-stack-width={FLOATING_STACK_WIDTH_PX}
      aria-label={t('Feature rail')}
    >
      {panels.map((panel) => (
        <section
          key={panel.id}
          className="gag-card"
          aria-label={panel.title}
          data-stack-panel={panel.id}
        >
          <div className="gag-card-header">
            <span>{panel.title}</span>
            {onClosePanel ? (
              <button
                type="button"
                className="gag-btn gag-btn-ghost gag-btn-icon"
                aria-label={`${t('Close')} ${panel.title}`}
                onClick={() => onClosePanel(panel.id)}
              >
                <IconClose size={14} />
              </button>
            ) : null}
          </div>
          <div
            className="gag-card-body"
            style={{ maxHeight: '360px', overflowY: 'auto' }}
          >
            {panel.content}
          </div>
        </section>
      ))}
    </aside>
  );
}

export interface RunSteerRecord {
  id: string;
  summary: string;
  queuedAt?: string;
  consumedAt?: string;
  status: 'queued' | 'injected' | 'ack';
}

export interface RunMetricItem {
  runId: string;
  turnIndex: number;
  cacheHitPercent: number | null;
  toolCallCount: number;
  durationMs: number;
  costDisplay?: string;
  steers?: readonly RunSteerRecord[];
}

export interface RunsPanelViewProps {
  runs: readonly RunMetricItem[];
}

/**
 * Detailed `runs` panel metrics view displaying per-turn Cache Hit %, Steer
 * injection log, tool call count, duration, and provider cost (FUN-123 §3.3.2).
 */
export function RunsPanelView({ runs }: RunsPanelViewProps) {
  const t = useGagT();
  if (runs.length === 0) {
    return <div className="gag-state-box">{t('No data available')}</div>;
  }

  return (
    <div
      style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}
      data-runs-panel="true"
    >
      {runs.map((run) => (
        <div key={run.runId} className="gag-card" data-run-id={run.runId}>
          <div className="gag-card-header gag-tabular">
            <span>#{run.turnIndex}</span>
            <span>{(run.durationMs / 1000).toFixed(2)}s</span>
          </div>
          <div className="gag-card-body gag-tabular" style={{ fontSize: 'var(--gag-text-xs)' }}>
            <div>
              {t('Cache hit rate')}:{' '}
              {run.cacheHitPercent !== null ? `${run.cacheHitPercent.toFixed(1)}%` : '--'}
            </div>
            <div>
              {t('Tools')}: {run.toolCallCount}
              {run.costDisplay ? ` · ${run.costDisplay}` : ''}
            </div>
            {run.steers && run.steers.length > 0 ? (
              <div data-run-steers="true">
                <strong>{t('Pending steer')}</strong>
                {run.steers.map((steer) => (
                  <div key={steer.id} className="gag-chip" style={{ marginTop: '4px' }}>
                    <span>{steer.summary}</span>
                    <span>[{steer.status}]</span>
                  </div>
                ))}
              </div>
            ) : null}
          </div>
        </div>
      ))}
    </div>
  );
}
