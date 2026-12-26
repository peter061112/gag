import { useMemo, useState, type ReactNode } from 'react';
import { AsyncStateView, type AsyncViewStatus } from '../containers/AsyncStateView.js';
import { useGagT } from '../i18n.js';
import {
  DIFF_DEFAULT_VIEWPORT_HEIGHT,
  DIFF_MAX_VIRTUAL_ROWS,
  DIFF_ROW_HEIGHT_PX,
  DIFF_SPLIT_MIN_WIDTH,
  computeVirtualWindow,
  flattenDiffRows,
  summarizeWorkspaceDiff,
  type DiffConflictBlock,
  type DiffFile,
  type ReviewDecision,
} from './diffModel.js';

export type DiffViewMode = 'unified' | 'split';
export type ConflictResolutionChoice = 'ours' | 'theirs' | 'both';

export interface CodeDiffViewProps {
  files: readonly DiffFile[];
  status?: AsyncViewStatus;
  errorMessage?: string;
  onRetry?: () => void;
  initialMode?: DiffViewMode;
  containerWidth?: number;
  viewportHeight?: number;
  initialScrollTop?: number;
  maxVirtualRows?: number;
  canEdit?: boolean;
  fileDecisions?: Readonly<Record<string, ReviewDecision>>;
  hunkDecisions?: Readonly<Record<string, ReviewDecision>>;
  onAcceptFile?: (filePath: string) => void;
  onRejectFile?: (filePath: string) => void;
  onAcceptHunk?: (filePath: string, hunkId: string) => void;
  onRejectHunk?: (filePath: string, hunkId: string) => void;
  onResolveConflict?: (
    conflict: DiffConflictBlock,
    choice: ConflictResolutionChoice,
  ) => void;
  conflictSlot?: (conflict: DiffConflictBlock) => ReactNode;
}

/**
 * CodeDiffView with unified/split switching (container-width fallback < 680px,
 * container-driven layout), +N -M summary header, collapsible unchanged context, file & hunk
 * Accept/Reject wired to merge_select, conflictSlot, and windowed virtualization
 * strictly capping active DOM rows <= 80 even on 10,000+ line diffs (FUN-147 §2).
 */
export function CodeDiffView({
  files,
  status = 'data',
  errorMessage,
  onRetry,
  initialMode = 'unified',
  containerWidth = 960,
  viewportHeight = DIFF_DEFAULT_VIEWPORT_HEIGHT,
  initialScrollTop = 0,
  maxVirtualRows = DIFF_MAX_VIRTUAL_ROWS,
  canEdit = true,
  fileDecisions = {},
  hunkDecisions = {},
  onAcceptFile,
  onRejectFile,
  onAcceptHunk,
  onRejectHunk,
  onResolveConflict,
  conflictSlot,
}: CodeDiffViewProps) {
  const t = useGagT();
  const [requestedMode, setRequestedMode] = useState<DiffViewMode>(initialMode);
  const [activeFilePath, setActiveFilePath] = useState<string>(
    files[0]?.path ?? '',
  );
  const [expandedFolds, setExpandedFolds] = useState<Set<string>>(() => new Set());
  const [scrollTop, setScrollTop] = useState<number>(initialScrollTop);

  const forcedUnified =
    requestedMode === 'split' && containerWidth < DIFF_SPLIT_MIN_WIDTH;
  const effectiveMode: DiffViewMode = forcedUnified ? 'unified' : requestedMode;

  const summary = useMemo(() => summarizeWorkspaceDiff(files), [files]);

  const activeFile =
    files.find((f) => f.path === activeFilePath) ?? files[0] ?? null;

  const rows = useMemo(
    () =>
      activeFile && !activeFile.binary
        ? flattenDiffRows(activeFile, { expandedFoldIds: expandedFolds })
        : [],
    [activeFile, expandedFolds],
  );

  const virtualWindow = useMemo(
    () =>
      computeVirtualWindow(
        rows.length,
        scrollTop,
        viewportHeight,
        DIFF_ROW_HEIGHT_PX,
        8,
        maxVirtualRows,
      ),
    [rows.length, scrollTop, viewportHeight, maxVirtualRows],
  );

  const visibleRows = rows.slice(virtualWindow.startIndex, virtualWindow.endIndex);

  return (
    <AsyncStateView
      status={status}
      errorMessage={errorMessage}
      onRetry={onRetry}
    >
      <div
        className="gag-diff-container"
        data-code-diff-view="true"
        data-diff-mode={effectiveMode}
        data-container-width={containerWidth}
        data-total-rows={rows.length}
        data-rendered-rows={visibleRows.length}
      >
        {/* Multi-file +N -M summary header */}
        <div className="gag-card-header" style={{ flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <span className="gag-tabular" data-diff-summary="true">
              {summary.fileCount} files ·{' '}
              <span style={{ color: 'var(--gag-diff-add-ink)' }}>
                +{summary.additions}
              </span>{' '}
              <span style={{ color: 'var(--gag-diff-del-ink)' }}>
                -{summary.deletions}
              </span>
            </span>
          </div>
          <div style={{ display: 'flex', gap: '4px' }}>
            <button
              type="button"
              className="gag-chip"
              aria-pressed={effectiveMode === 'unified'}
              onClick={() => setRequestedMode('unified')}
            >
              {t('Unified view')}
            </button>
            <button
              type="button"
              className="gag-chip"
              aria-pressed={effectiveMode === 'split'}
              onClick={() => setRequestedMode('split')}
            >
              {t('Split view')}
            </button>
          </div>
        </div>

        {forcedUnified ? (
          <div
            className="gag-banner gag-banner-info"
            data-diff-narrow-fallback="true"
          >
            <span>{t('Auto-switched to unified view due to narrow container')}</span>
          </div>
        ) : null}

        {/* File jump pills */}
        {files.length > 0 ? (
          <div
            style={{
              display: 'flex',
              gap: '6px',
              flexWrap: 'wrap',
              padding: '8px 12px',
              borderBottom: '1px solid var(--gag-line-subtle)',
            }}
          >
            {files.map((file) => {
              const fDecision = fileDecisions[file.path] ?? file.decision ?? 'pending';
              return (
                <button
                  key={file.path}
                  type="button"
                  className="gag-chip"
                  aria-pressed={activeFile?.path === file.path}
                  data-diff-file-tab={file.path}
                  onClick={() => {
                    setActiveFilePath(file.path);
                    setScrollTop(0);
                  }}
                >
                  <span className="gag-badge">{file.status}</span>
                  <span>{file.path}</span>
                  {fDecision !== 'pending' ? (
                    <span
                      className={
                        fDecision === 'accepted'
                          ? 'gag-badge gag-badge-success'
                          : 'gag-badge gag-badge-danger'
                      }
                    >
                      {fDecision === 'accepted' ? t('Accepted') : t('Rejected')}
                    </span>
                  ) : null}
                </button>
              );
            })}
          </div>
        ) : null}

        {activeFile ? (
          <div>
            {/* File-level Accept / Reject controls */}
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                padding: '8px 12px',
                borderBottom: '1px solid var(--gag-line-subtle)',
              }}
            >
              <code style={{ fontFamily: 'var(--gag-font-mono)' }}>
                {activeFile.path}
              </code>
              <div style={{ display: 'flex', gap: '6px' }}>
                {onAcceptFile ? (
                  <button
                    type="button"
                    className="gag-btn gag-btn-primary gag-btn-sm"
                    disabled={!canEdit}
                    data-accept-file={activeFile.path}
                    onClick={() => onAcceptFile(activeFile.path)}
                  >
                    {t('Accept file')}
                  </button>
                ) : null}
                {onRejectFile ? (
                  <button
                    type="button"
                    className="gag-btn gag-btn-danger gag-btn-sm"
                    disabled={!canEdit}
                    data-reject-file={activeFile.path}
                    onClick={() => onRejectFile(activeFile.path)}
                  >
                    {t('Reject file')}
                  </button>
                ) : null}
              </div>
            </div>

            {/* 3-way merge conflict blocks */}
            {activeFile.conflicts && activeFile.conflicts.length > 0 ? (
              <div
                style={{ padding: '8px 12px', display: 'flex', flexDirection: 'column', gap: '8px' }}
                data-diff-conflicts="true"
              >
                {activeFile.conflicts.map((conflict) =>
                  conflictSlot ? (
                    <div key={conflict.id} data-conflict-slot={conflict.id}>
                      {conflictSlot(conflict)}
                    </div>
                  ) : (
                    <div
                      key={conflict.id}
                      className="gag-card"
                      style={{ background: 'var(--gag-diff-conflict-bg)' }}
                      data-conflict-block={conflict.id}
                    >
                      <div className="gag-card-header">
                        <span>{t('Merge conflict detected')}</span>
                        <div style={{ display: 'flex', gap: '4px' }}>
                          <button
                            type="button"
                            className="gag-btn gag-btn-sm"
                            disabled={!canEdit}
                            onClick={() => onResolveConflict?.(conflict, 'ours')}
                          >
                            {t('Keep ours')}
                          </button>
                          <button
                            type="button"
                            className="gag-btn gag-btn-sm"
                            disabled={!canEdit}
                            onClick={() => onResolveConflict?.(conflict, 'theirs')}
                          >
                            {t('Take theirs')}
                          </button>
                          <button
                            type="button"
                            className="gag-btn gag-btn-sm"
                            disabled={!canEdit}
                            onClick={() => onResolveConflict?.(conflict, 'both')}
                          >
                            {t('Keep both')}
                          </button>
                        </div>
                      </div>
                      <div className="gag-card-body" style={{ fontFamily: 'var(--gag-font-mono)', fontSize: 'var(--gag-text-xs)' }}>
                        <pre style={{ margin: 0 }}>OURS: {conflict.ours}</pre>
                        {conflict.base !== undefined ? (
                          <pre style={{ margin: 0 }}>BASE: {conflict.base}</pre>
                        ) : null}
                        <pre style={{ margin: 0 }}>THEIRS: {conflict.theirs}</pre>
                      </div>
                    </div>
                  ),
                )}
              </div>
            ) : null}

            {/* Binary fallback or virtualized diff viewport */}
            {activeFile.binary ? (
              <div className="gag-state-box" data-binary-diff-fallback="true">
                {t('Binary file diff omitted')}
              </div>
            ) : (
              <div
                style={{
                  maxHeight: `${viewportHeight}px`,
                  overflowY: 'auto',
                  position: 'relative',
                }}
                data-diff-viewport="true"
                onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
              >
                <div style={{ height: `${virtualWindow.topSpacerPx}px` }} aria-hidden="true" />
                {visibleRows.map((row) => {
                  if (row.type === 'hunk-header') {
                    const hDecision =
                      hunkDecisions[`${activeFile.path}:${row.hunkId}`] ??
                      row.decision;
                    return (
                      <div
                        key={row.key}
                        className="gag-diff-hunk"
                        data-diff-row="hunk-header"
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          padding: '2px 12px',
                          fontFamily: 'var(--gag-font-mono)',
                          fontSize: 'var(--gag-text-xs)',
                        }}
                      >
                        <span>{row.header}</span>
                        <div style={{ display: 'flex', gap: '4px', alignItems: 'center' }}>
                          {hDecision !== 'pending' ? (
                            <span
                              className={
                                hDecision === 'accepted'
                                  ? 'gag-badge gag-badge-success'
                                  : 'gag-badge gag-badge-danger'
                              }
                            >
                              {hDecision === 'accepted' ? t('Accepted') : t('Rejected')}
                            </span>
                          ) : null}
                          {onAcceptHunk ? (
                            <button
                              type="button"
                              className="gag-btn gag-btn-sm"
                              disabled={!canEdit}
                              data-accept-hunk={row.hunkId}
                              onClick={() => onAcceptHunk(activeFile.path, row.hunkId)}
                            >
                              {t('Accept hunk')}
                            </button>
                          ) : null}
                          {onRejectHunk ? (
                            <button
                              type="button"
                              className="gag-btn gag-btn-sm"
                              disabled={!canEdit}
                              data-reject-hunk={row.hunkId}
                              onClick={() => onRejectHunk(activeFile.path, row.hunkId)}
                            >
                              {t('Reject hunk')}
                            </button>
                          ) : null}
                        </div>
                      </div>
                    );
                  }

                  if (row.type === 'fold') {
                    return (
                      <div
                        key={row.key}
                        data-diff-row="fold"
                        style={{
                          padding: '2px 12px',
                          background: 'var(--gag-surface-muted)',
                          borderTop: '1px solid var(--gag-line-subtle)',
                          borderBottom: '1px solid var(--gag-line-subtle)',
                        }}
                      >
                        <button
                          type="button"
                          className="gag-btn gag-btn-ghost gag-btn-sm"
                          onClick={() =>
                            setExpandedFolds((prev) => new Set([...prev, row.foldId]))
                          }
                        >
                          {t('Expand {{count}} unchanged lines', {
                            count: row.hiddenCount,
                          })}
                        </button>
                      </div>
                    );
                  }

                  const { line } = row;
                  const rowTone =
                    line.kind === 'add'
                      ? 'gag-diff-add'
                      : line.kind === 'del'
                        ? 'gag-diff-del'
                        : '';

                  if (effectiveMode === 'split') {
                    return (
                      <div
                        key={row.key}
                        className={`gag-diff-row gag-diff-row-split ${rowTone}`}
                        data-diff-row="line"
                      >
                        <span className="gag-tabular" style={{ padding: '0 6px', color: 'var(--gag-text-3)' }}>
                          {line.kind !== 'add' ? (line.oldLine ?? '') : ''}
                        </span>
                        <span style={{ padding: '0 6px', whiteSpace: 'pre' }}>
                          {line.kind !== 'add' ? line.text : ''}
                        </span>
                        <span className="gag-tabular" style={{ padding: '0 6px', color: 'var(--gag-text-3)' }}>
                          {line.kind !== 'del' ? (line.newLine ?? '') : ''}
                        </span>
                        <span style={{ padding: '0 6px', whiteSpace: 'pre' }}>
                          {line.kind !== 'del' ? line.text : ''}
                        </span>
                      </div>
                    );
                  }

                  return (
                    <div
                      key={row.key}
                      className={`gag-diff-row ${rowTone}`}
                      data-diff-row="line"
                    >
                      <span className="gag-tabular" style={{ padding: '0 6px', color: 'var(--gag-text-3)' }}>
                        {line.oldLine ?? ''}
                      </span>
                      <span className="gag-tabular" style={{ padding: '0 6px', color: 'var(--gag-text-3)' }}>
                        {line.newLine ?? ''}
                      </span>
                      <span style={{ padding: '0 6px', whiteSpace: 'pre' }}>
                        {line.kind === 'add' ? '+' : line.kind === 'del' ? '-' : ' '}
                        {line.text}
                      </span>
                    </div>
                  );
                })}
                <div style={{ height: `${virtualWindow.bottomSpacerPx}px` }} aria-hidden="true" />
              </div>
            )}
          </div>
        ) : null}
      </div>
    </AsyncStateView>
  );
}
