import { useState } from 'react';
import type { StepUpdatePayload } from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconChevronDown, IconChevronRight, IconTerminal } from '../icons.js';

export interface ToolActivityBarProps {
  step: StepUpdatePayload;
  defaultExpanded?: boolean;
}

/**
 * Single tool call status bar showing tool name, arguments summary, status,
 * elapsed duration, and expandable sanitized input/output (FUN-124 §4.2.2).
 */
export function ToolActivityBar({
  step,
  defaultExpanded = false,
}: ToolActivityBarProps) {
  const t = useGagT();
  const [expanded, setExpanded] = useState(defaultExpanded);

  const status = (step.status ?? 'running').toLowerCase();
  const badgeClass =
    status === 'failed' || status === 'error'
      ? 'gag-badge gag-badge-danger'
      : status === 'completed' || status === 'success' || status === 'done'
        ? 'gag-badge gag-badge-success'
        : 'gag-badge gag-badge-accent';

  return (
    <div
      className="gag-card"
      data-tool-activity-bar="true"
      data-tool-name={step.tool_name ?? ''}
      data-tool-status={status}
    >
      <button
        type="button"
        className="gag-card-header"
        style={{ border: 'none', width: '100%', cursor: 'pointer', textAlign: 'left' }}
        aria-expanded={expanded}
        onClick={() => setExpanded((prev) => !prev)}
      >
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
          {expanded ? <IconChevronDown size={14} /> : <IconChevronRight size={14} />}
          <IconTerminal size={14} />
          <strong>{step.tool_name ?? step.step_id ?? 'tool'}</strong>
          {step.args_summary ? (
            <span style={{ color: 'var(--gag-text-3)', fontWeight: 400 }}>
              {step.args_summary}
            </span>
          ) : null}
        </span>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
          {step.duration_ms !== undefined ? (
            <span className="gag-tabular" style={{ fontSize: 'var(--gag-text-xs)' }}>
              {(step.duration_ms / 1000).toFixed(2)}s
            </span>
          ) : null}
          <span className={badgeClass}>{status}</span>
        </span>
      </button>

      {expanded ? (
        <div className="gag-card-body" style={{ fontSize: 'var(--gag-text-xs)' }}>
          {step.args_summary ? (
            <div>
              <strong>Args:</strong> <code>{step.args_summary}</code>
            </div>
          ) : null}
          {step.result_summary ? (
            <div>
              <strong>Result:</strong> <span>{step.result_summary}</span>
            </div>
          ) : null}
          {step.error ? (
            <div style={{ color: 'var(--gag-danger)' }}>
              <strong>{t('Failed')}:</strong> {step.error}
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
