import {
  EFFORT_LEVELS,
  getEffortLimits,
  type EffortLevel,
  type EffortSelection,
} from '@gag/ui-core';
import { useGagT } from '../i18n.js';

export interface EffortSelectorProps {
  value: EffortSelection;
  supportedEfforts?: readonly EffortLevel[];
  disabled?: boolean;
  onChange: (next: EffortSelection) => void;
}

const EFFORT_LABELS: Record<EffortLevel, string> = {
  none: 'None',
  low: 'Low',
  medium: 'Medium',
  high: 'High',
  xhigh: 'XHigh',
  max: 'Max',
  ultra: 'Ultra',
};

/**
 * 7-tier canonical effort selector (`none`..`ultra`) paired with an orthogonal
 * `+ultra` concurrent exploration toggle, synchronized native `<select>`, and
 * recommended subagent concurrency hint (FUN-124 §2.3.1).
 */
export function EffortSelector({
  value,
  supportedEfforts = EFFORT_LEVELS,
  disabled = false,
  onChange,
}: EffortSelectorProps) {
  const t = useGagT();
  const available = EFFORT_LEVELS.filter((level) =>
    supportedEfforts.includes(level),
  );
  const limits = getEffortLimits(value.effort, value.ultraConcurrent);

  return (
    <div
      data-effort-selector="true"
      data-effort-level={value.effort}
      data-ultra-concurrent={value.ultraConcurrent ? 'true' : 'false'}
      style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}
    >
      <label
        style={{
          display: 'inline-flex',
          alignItems: 'center',
          gap: '4px',
          fontSize: 'var(--gag-text-xs)',
        }}
      >
        <span>{t('Effort')}</span>
        <select
          className="gag-input"
          aria-label={t('Effort')}
          style={{ width: 'auto', minHeight: '26px', padding: '0 8px' }}
          disabled={disabled}
          value={value.effort}
          onChange={(e) =>
            onChange({
              effort: e.target.value as EffortLevel,
              ultraConcurrent: value.ultraConcurrent,
            })
          }
        >
          {available.map((level) => {
            const optLimits = getEffortLimits(level, value.ultraConcurrent);
            return (
              <option key={level} value={level}>
                {EFFORT_LABELS[level]} ({optLimits.subagentPool})
              </option>
            );
          })}
        </select>
      </label>

      <button
        type="button"
        className="gag-chip"
        disabled={disabled}
        aria-pressed={value.ultraConcurrent}
        data-ultra-toggle="true"
        onClick={() =>
          onChange({
            effort: value.effort,
            ultraConcurrent: !value.ultraConcurrent,
          })
        }
      >
        {t('Ultra concurrent')}
      </button>

      <span
        className="gag-badge gag-tabular"
        data-recommended-subagents={limits.subagentPool}
      >
        {t('Recommended subagents: {{count}}', { count: limits.subagentPool })}
      </span>
    </div>
  );
}
