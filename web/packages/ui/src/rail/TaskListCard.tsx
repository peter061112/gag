import { useEffect, useState } from 'react';
import type { SteerEventPayload, TaskItem } from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconCheck, IconChevronLeft, IconChevronRight } from '../icons.js';

export type NormalizedTaskStatus =
  | 'pending'
  | 'in_progress'
  | 'completed'
  | 'failed'
  | 'skipped';

/**
 * Normalizes upstream task statuses into the canonical 5-state model (FUN-123 §4.1).
 */
export function normalizeTaskStatus(raw: string): NormalizedTaskStatus {
  const norm = raw.trim().toLowerCase();
  if (norm === 'completed' || norm === 'done' || norm === 'success' || norm === 'passed') {
    return 'completed';
  }
  if (norm === 'in_progress' || norm === 'running' || norm === 'active' || norm === 'working') {
    return 'in_progress';
  }
  if (norm === 'failed' || norm === 'error' || norm === 'errored') {
    return 'failed';
  }
  if (norm === 'skipped' || norm === 'cancelled' || norm === 'canceled') {
    return 'skipped';
  }
  return 'pending';
}

export interface TaskListCardProps {
  taskTurns: readonly (readonly TaskItem[])[];
  activeSteers?: readonly SteerEventPayload[];
  initialTurnIndex?: number;
}

const STATUS_LABEL_KEY: Record<NormalizedTaskStatus, string> = {
  pending: 'Pending',
  in_progress: 'In progress',
  completed: 'Completed',
  failed: 'Failed',
  skipped: 'Skipped',
};

const STATUS_BADGE_CLASS: Record<NormalizedTaskStatus, string> = {
  pending: 'gag-badge',
  in_progress: 'gag-badge gag-badge-accent',
  completed: 'gag-badge gag-badge-success',
  failed: 'gag-badge gag-badge-danger',
  skipped: 'gag-badge',
};

/**
 * Multi-turn task progress card with 5-state normalization, ARIA progressbar,
 * live pulse indicator, steer queue banner, and 1/N turn auto-follow (FUN-123 §4).
 */
export function TaskListCard({
  taskTurns,
  activeSteers = [],
  initialTurnIndex,
}: TaskListCardProps) {
  const t = useGagT();
  const totalTurns = taskTurns.length;
  const latestIndex = Math.max(0, totalTurns - 1);

  const [turnIndex, setTurnIndex] = useState<number>(
    initialTurnIndex !== undefined
      ? Math.max(0, Math.min(latestIndex, initialTurnIndex))
      : latestIndex,
  );
  const [autoFollow, setAutoFollow] = useState<boolean>(
    initialTurnIndex === undefined || initialTurnIndex >= latestIndex,
  );

  useEffect(() => {
    if (autoFollow) {
      setTurnIndex(latestIndex);
    }
  }, [latestIndex, autoFollow]);

  const currentTasks = taskTurns[turnIndex] ?? [];
  const normalized = currentTasks.map((task) => ({
    ...task,
    normalizedStatus: normalizeTaskStatus(task.status),
  }));

  const doneCount = normalized.filter(
    (item) => item.normalizedStatus === 'completed' || item.normalizedStatus === 'skipped',
  ).length;
  const totalCount = normalized.length;
  const progressPct = totalCount > 0 ? Math.round((doneCount / totalCount) * 100) : 0;

  function goToTurn(nextIdx: number) {
    const clamped = Math.max(0, Math.min(latestIndex, nextIdx));
    setTurnIndex(clamped);
    setAutoFollow(clamped === latestIndex);
  }

  return (
    <div className="gag-card" data-task-list-card="true" data-auto-follow={autoFollow ? 'true' : 'false'}>
      <div className="gag-card-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <span>{t('Tasks')}</span>
          <span className="gag-badge gag-tabular" data-task-count-pill="true">
            {doneCount}/{totalCount}
          </span>
        </div>

        {totalTurns > 1 ? (
          <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
            <button
              type="button"
              className="gag-btn gag-btn-ghost gag-btn-sm"
              aria-label={t('Previous')}
              disabled={turnIndex <= 0}
              onClick={() => goToTurn(turnIndex - 1)}
            >
              <IconChevronLeft size={12} />
            </button>
            <span className="gag-tabular" data-turn-indicator="true">
              {turnIndex + 1}/{totalTurns}
            </span>
            <button
              type="button"
              className="gag-btn gag-btn-ghost gag-btn-sm"
              aria-label={t('Next')}
              disabled={turnIndex >= latestIndex}
              onClick={() => goToTurn(turnIndex + 1)}
            >
              <IconChevronRight size={12} />
            </button>
          </div>
        ) : null}
      </div>

      {/* Steer queued banner */}
      {activeSteers.length > 0 ? (
        <div className="gag-banner gag-banner-info" data-steer-banner="true">
          <span>
            {t('Pending steer')} ({activeSteers.length}):{' '}
            {activeSteers[activeSteers.length - 1]?.summary ?? ''}
          </span>
        </div>
      ) : null}

      {/* Back to latest hint when viewing historical turn */}
      {!autoFollow && totalTurns > 1 ? (
        <div className="gag-banner" data-back-to-latest-bar="true">
          <span>
            {turnIndex + 1}/{totalTurns}
          </span>
          <button
            type="button"
            className="gag-btn gag-btn-sm"
            onClick={() => goToTurn(latestIndex)}
          >
            {t('Back to latest')}
          </button>
        </div>
      ) : null}

      <div className="gag-card-body">
        <div
          className="gag-progress-track"
          role="progressbar"
          aria-label={t('Tasks')}
          aria-valuemin={0}
          aria-valuemax={totalCount}
          aria-valuenow={doneCount}
        >
          <div className="gag-progress-fill" style={{ width: `${progressPct}%` }} />
        </div>

        {normalized.length === 0 ? (
          <div className="gag-state-box">{t('No data available')}</div>
        ) : (
          <ul
            style={{
              listStyle: 'none',
              margin: 0,
              padding: 0,
              display: 'flex',
              flexDirection: 'column',
              gap: '6px',
            }}
          >
            {normalized.map((task) => (
              <li
                key={task.id}
                data-task-status={task.normalizedStatus}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '8px',
                }}
              >
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
                  {task.normalizedStatus === 'in_progress' ? (
                    <span className="gag-dot gag-dot-live" aria-hidden="true" />
                  ) : task.normalizedStatus === 'completed' ? (
                    <IconCheck size={14} />
                  ) : (
                    <span className="gag-dot" aria-hidden="true" />
                  )}
                  <span>{task.title}</span>
                </span>
                <span className={STATUS_BADGE_CLASS[task.normalizedStatus]}>
                  {t(STATUS_LABEL_KEY[task.normalizedStatus])}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
