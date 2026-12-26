import { useEffect, useMemo, useRef, useState } from 'react';
import {
  computeUsageSummary,
  type CompactionState,
  type ContextBreakdownKey,
  type EscapeChain,
  type UsageUpdatePayload,
  type WorkbenchEscapeLevel,
} from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconClose } from '../icons.js';
import { GagPortal } from '../portal.js';

export const USAGE_RING_LEAVE_GRACE_MS = 250;

const SEGMENT_META: Record<
  ContextBreakdownKey,
  { labelKey: string; colorVar: string }
> = {
  system_prompt_tokens: { labelKey: 'System', colorVar: 'var(--gag-seg-system)' },
  tools_schema_tokens: { labelKey: 'Tools', colorVar: 'var(--gag-seg-tools)' },
  history_tokens: { labelKey: 'History', colorVar: 'var(--gag-seg-history)' },
  tool_outputs_tokens: { labelKey: 'Tool outputs', colorVar: 'var(--gag-seg-outputs)' },
  active_turn_tokens: { labelKey: 'Active turn', colorVar: 'var(--gag-seg-active)' },
};

export interface UsageRingProps {
  usage: UsageUpdatePayload;
  compaction?: CompactionState;
  initialOpen?: boolean;
  initialCompactDialogOpen?: boolean;
  canEdit?: boolean;
  escapeChain?: EscapeChain<WorkbenchEscapeLevel>;
  onTriggerCompact?: (command: string, focus: string) => void | Promise<void>;
}

/**
 * Zero-dependency 22x22 SVG UsageRing anchored to `limit = U_max`, switching
 * to `var(--gag-warning)` at `>= 85%`, with smart-flip Portal popover (250ms
 * leave grace, focus & click-pin), 5-segment mutually exclusive breakdown bar,
 * separate Cache Hit % & provider cost, partial-history disclaimer, and
 * lightweight `/compact <focus>` confirm modal with re-entry lock (FUN-124 §3).
 */
export function UsageRing({
  usage,
  compaction,
  initialOpen = false,
  initialCompactDialogOpen = false,
  canEdit = true,
  escapeChain,
  onTriggerCompact,
}: UsageRingProps) {
  const t = useGagT();
  const summary = useMemo(() => computeUsageSummary(usage), [usage]);

  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const [pinned, setPinned] = useState(initialOpen);
  const [compactDialogOpen, setCompactDialogOpen] = useState(initialCompactDialogOpen);
  const [compactFocus, setCompactFocus] = useState('');
  const [submittingCompact, setSubmittingCompact] = useState(false);

  const leaveTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);

  const popoverOpen = hovered || focused || pinned;
  const isCompacting = submittingCompact || compaction?.phase === 'start';

  useEffect(() => {
    if (compaction?.phase === 'done' || compaction?.phase === 'failed') {
      setSubmittingCompact(false);
    }
  }, [compaction?.phase]);

  useEffect(() => {
    return () => {
      if (leaveTimerRef.current) clearTimeout(leaveTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (!escapeChain) return;
    if (compactDialogOpen) {
      return escapeChain.register(
        'dialog',
        () => {
          setCompactDialogOpen(false);
          return true;
        },
        { restoreFocus: () => triggerRef.current?.focus() },
      );
    }
    if (popoverOpen) {
      return escapeChain.register(
        'more',
        () => {
          setPinned(false);
          setHovered(false);
          setFocused(false);
          return true;
        },
        { restoreFocus: () => triggerRef.current?.focus() },
      );
    }
    return undefined;
  }, [escapeChain, compactDialogOpen, popoverOpen]);

  function enterInteractive() {
    if (leaveTimerRef.current) {
      clearTimeout(leaveTimerRef.current);
      leaveTimerRef.current = null;
    }
    setHovered(true);
  }

  function scheduleLeave() {
    if (leaveTimerRef.current) {
      clearTimeout(leaveTimerRef.current);
    }
    leaveTimerRef.current = setTimeout(() => {
      setHovered(false);
    }, USAGE_RING_LEAVE_GRACE_MS);
  }

  const clampedDash = Math.max(0, Math.min(100, summary.occupancyPercent));
  const strokeColor = summary.isWarning
    ? 'var(--gag-warning)'
    : 'var(--gag-ai-accent-hover)';

  const estimatedReclaimable = Math.round(
    (usage.context_breakdown.history_tokens +
      usage.context_breakdown.tool_outputs_tokens) *
      0.5,
  );

  async function handleConfirmCompact() {
    if (isCompacting || !canEdit) {
      return;
    }
    setSubmittingCompact(true);
    const trimmedFocus = compactFocus.trim();
    const command = trimmedFocus ? `/compact ${trimmedFocus}` : '/compact';
    try {
      await onTriggerCompact?.(command, trimmedFocus);
    } finally {
      setCompactDialogOpen(false);
      setCompactFocus('');
      if (compaction?.phase !== 'start') {
        setSubmittingCompact(false);
      }
    }
  }

  const currencySymbol = usage.currency === 'CNY' || usage.currency === '¥' ? '¥' : '$';
  const showPartialDisclaimer = summary.hasPartialHistory || !usage.cost_known;

  return (
    <div
      data-usage-ring="true"
      data-usage-warning={summary.isWarning ? 'true' : 'false'}
      style={{ position: 'relative', display: 'inline-flex', alignItems: 'center' }}
      onMouseEnter={enterInteractive}
      onMouseLeave={scheduleLeave}
    >
      <button
        ref={triggerRef}
        type="button"
        className="gag-usage-trigger"
        aria-label={`${t('Context usage')} ${summary.occupancyPercent.toFixed(0)}%`}
        aria-expanded={popoverOpen}
        aria-haspopup="dialog"
        onFocus={() => setFocused(true)}
        onBlur={() => setFocused(false)}
        onClick={() => setPinned((p) => !p)}
      >
        <svg
          width={22}
          height={22}
          viewBox="0 0 22 22"
          aria-hidden="true"
          data-usage-svg="true"
        >
          <circle
            cx={11}
            cy={11}
            r={9}
            fill="none"
            stroke="var(--gag-line-subtle)"
            strokeWidth={2.5}
          />
          <circle
            cx={11}
            cy={11}
            r={9}
            fill="none"
            stroke={strokeColor}
            strokeWidth={2.5}
            pathLength={100}
            strokeDasharray={`${clampedDash} 100`}
            strokeLinecap="round"
            transform="rotate(-90 11 11)"
            data-ring-stroke={strokeColor}
          />
        </svg>
      </button>

      {/* Polite live region for compaction reclaimed token announcements */}
      <span className="gag-visually-hidden" aria-live="polite" data-compaction-live="true">
        {compaction?.phase === 'done'
          ? t('Reclaimed {{tokens}} tokens', { tokens: compaction.lastSavedTokens })
          : ''}
      </span>

      {popoverOpen ? (
        <GagPortal>
          <div
            className="gag-popover gag-tabular"
            role="dialog"
            aria-label={t('Context usage')}
            data-usage-popover="true"
            onMouseEnter={enterInteractive}
            onMouseLeave={scheduleLeave}
          >
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                marginBottom: '8px',
              }}
            >
              <strong>{t('Context usage')}</strong>
              <span
                className={
                  summary.isWarning
                    ? 'gag-badge gag-badge-warning'
                    : 'gag-badge gag-badge-accent'
                }
              >
                {summary.occupancyPercent.toFixed(1)}%
              </span>
            </div>

            <div style={{ fontSize: 'var(--gag-text-xs)', marginBottom: '6px' }}>
              {summary.used.toLocaleString()} / {summary.limit.toLocaleString()} tokens
              {usage.compact_threshold !== undefined ? (
                <span>
                  {' '}
                  · {t('Compact threshold')}: {usage.compact_threshold.toLocaleString()}
                </span>
              ) : null}
              {usage.physical_limit !== undefined ? (
                <span>
                  {' '}
                  · {t('Physical window')}: {usage.physical_limit.toLocaleString()}
                </span>
              ) : null}
            </div>

            {/* 5-segment mutually exclusive breakdown bar (sum === used) */}
            <div
              className="gag-breakdown-bar"
              data-context-breakdown-bar="true"
              aria-label={t('Context usage')}
            >
              {summary.segments.map((seg) => (
                <div
                  key={seg.key}
                  data-breakdown-segment={seg.key}
                  data-segment-tokens={seg.tokens}
                  style={{
                    width: `${seg.percentOfUsed}%`,
                    background: SEGMENT_META[seg.key].colorVar,
                  }}
                  title={`${t(SEGMENT_META[seg.key].labelKey)}: ${seg.tokens}`}
                />
              ))}
            </div>

            <div
              style={{
                display: 'grid',
                gridTemplateColumns: '1fr auto',
                gap: '4px 12px',
                fontSize: 'var(--gag-text-xs)',
                marginTop: '8px',
              }}
            >
              {summary.segments.map((seg) => (
                <div
                  key={seg.key}
                  style={{ display: 'contents' }}
                  data-breakdown-row={seg.key}
                >
                  <span>{t(SEGMENT_META[seg.key].labelKey)}</span>
                  <span>
                    {seg.tokens.toLocaleString()} ({seg.percentOfUsed.toFixed(1)}%)
                  </span>
                </div>
              ))}
              <span>{t('Headroom')}</span>
              <span data-headroom-tokens={summary.headroomTokens}>
                {summary.headroomTokens.toLocaleString()}
              </span>
            </div>

            {/* Separate Cache Hit % row (prefix subset, never double-counted in 5 segments) */}
            <div
              style={{
                marginTop: '8px',
                paddingTop: '8px',
                borderTop: '1px solid var(--gag-line-subtle)',
                fontSize: 'var(--gag-text-xs)',
                display: 'flex',
                flexDirection: 'column',
                gap: '4px',
              }}
            >
              <div data-cache-hit-row="true">
                <strong>{t('Cache hit rate')}:</strong>{' '}
                {summary.cacheHitPercent !== null
                  ? `${summary.cacheHitPercent.toFixed(1)}%`
                  : '--'}{' '}
                (read: {usage.cache_read_tokens.toLocaleString()}, write:{' '}
                {usage.cache_write_tokens.toLocaleString()})
              </div>

              <div>
                Total: {(usage.total_tokens ?? usage.used).toLocaleString()} · In:{' '}
                {(usage.input_tokens ?? usage.used).toLocaleString()} · Out:{' '}
                {(usage.output_tokens ?? 0).toLocaleString()}
              </div>

              {usage.cost_known ? (
                <div data-provider-cost="true">
                  {t('Provider cost')}: {currencySymbol}
                  {usage.cost_usd.toFixed(4)}
                </div>
              ) : null}

              {usage.model || usage.duration_ms !== undefined ? (
                <div style={{ color: 'var(--gag-text-3)' }}>
                  {usage.model ?? ''}
                  {usage.duration_ms !== undefined
                    ? ` · ${(usage.duration_ms / 1000).toFixed(2)}s`
                    : ''}
                </div>
              ) : null}

              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  marginTop: '4px',
                }}
              >
                <span className="gag-badge" data-compaction-count={compaction?.count ?? 0}>
                  {t('Compactions')}: {compaction?.count ?? 0}
                </span>
                {onTriggerCompact ? (
                  <button
                    type="button"
                    className="gag-btn gag-btn-sm"
                    disabled={!canEdit || isCompacting}
                    data-open-compact-dialog="true"
                    onClick={() => setCompactDialogOpen(true)}
                  >
                    {isCompacting ? t('Compacting...') : t('Manual compact')}
                  </button>
                ) : null}
              </div>

              {showPartialDisclaimer ? (
                <div
                  data-partial-history-disclaimer="true"
                  style={{ color: 'var(--gag-text-3)', marginTop: '4px' }}
                >
                  {t('Partial history disclaimer')}
                </div>
              ) : null}
            </div>
          </div>
        </GagPortal>
      ) : null}

      {/* Lightweight /compact <focus> confirm modal with re-entry lock */}
      {compactDialogOpen ? (
        <GagPortal>
          <div className="gag-backdrop" data-compact-confirm-dialog="true">
            <div
              className="gag-dialog"
              role="dialog"
              aria-modal="true"
              aria-label={t('Compact dialog title')}
            >
              <div className="gag-card-header">
                <span>{t('Compact dialog title')}</span>
                <button
                  type="button"
                  className="gag-btn gag-btn-ghost gag-btn-icon"
                  aria-label={t('Close')}
                  onClick={() => setCompactDialogOpen(false)}
                >
                  <IconClose size={16} />
                </button>
              </div>
              <div className="gag-card-body">
                <div className="gag-tabular">
                  {summary.used.toLocaleString()} / {summary.limit.toLocaleString()} (
                  {summary.occupancyPercent.toFixed(1)}%)
                </div>
                <div className="gag-badge gag-badge-info gag-tabular">
                  {t('Estimated reclaimable', {
                    tokens: estimatedReclaimable.toLocaleString(),
                  })}
                </div>
                <input
                  className="gag-input"
                  type="text"
                  aria-label={t('Compact focus placeholder')}
                  placeholder={t('Compact focus placeholder')}
                  value={compactFocus}
                  onChange={(e) => setCompactFocus(e.target.value)}
                />
                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
                  <button
                    type="button"
                    className="gag-btn"
                    onClick={() => setCompactDialogOpen(false)}
                  >
                    {t('Cancel')}
                  </button>
                  <button
                    type="button"
                    className="gag-btn gag-btn-primary"
                    disabled={isCompacting || !canEdit}
                    data-confirm-compact-btn="true"
                    onClick={() => void handleConfirmCompact()}
                  >
                    {isCompacting ? t('Compacting...') : t('Confirm')}
                  </button>
                </div>
              </div>
            </div>
          </div>
        </GagPortal>
      ) : null}
    </div>
  );
}
