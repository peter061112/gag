import { useMemo } from 'react';
import { useGagT } from '../i18n.js';
import { IconBranch } from '../icons.js';
import { computeDagLayout, type DagEntryNode } from './dagLayout.js';

export interface SessionTreePanelProps {
  nodes: readonly DagEntryNode[];
  headId: string | null;
  canEdit?: boolean;
  onSwitchBranch: (nodeId: string) => void;
  onForkFromNode?: (nodeId: string) => void;
}

/**
 * DAG branch topology visualization panel marking HEAD, `compaction`
 * (`surfaceOp: "replace"`) epoch boundaries, and `branch_summary` nodes, with
 * non-destructive `Switch Branch` and `Fork` actions (FUN-148 §2.2).
 */
export function SessionTreePanel({
  nodes,
  headId,
  canEdit = true,
  onSwitchBranch,
  onForkFromNode,
}: SessionTreePanelProps) {
  const t = useGagT();
  const rows = useMemo(() => computeDagLayout(nodes, headId), [nodes, headId]);

  if (rows.length === 0) {
    return <div className="gag-state-box">{t('No data available')}</div>;
  }

  return (
    <div
      data-session-tree-panel="true"
      aria-label={t('Branch tree')}
      style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}
    >
      {rows.map((row) => {
        const { node } = row;
        const preview = (node.summary ?? node.content).slice(0, 80);
        return (
          <div
            key={node.id}
            className="gag-card"
            data-dag-node={node.id}
            data-is-head={row.isHead ? 'true' : 'false'}
            data-is-compaction-replace={row.isCompactionReplace ? 'true' : 'false'}
            data-is-branch-summary={row.isBranchSummary ? 'true' : 'false'}
            style={{
              marginLeft: `${Math.min(row.column, 4) * 14}px`,
              borderColor: row.isHead
                ? 'var(--gag-ai-accent)'
                : row.isOnActivePath
                  ? 'var(--gag-line-strong)'
                  : undefined,
            }}
          >
            <div className="gag-card-header" style={{ flexWrap: 'wrap' }}>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
                <IconBranch size={13} />
                <strong>{node.role}</strong>
                {row.isHead ? (
                  <span className="gag-badge gag-badge-accent" data-head-badge="true">
                    HEAD
                  </span>
                ) : null}
                {row.isCompactionReplace ? (
                  <span
                    className="gag-badge gag-badge-warning"
                    data-compaction-replace-badge="true"
                  >
                    {t('Compaction boundary')}
                    {node.tokensBefore !== undefined && node.tokensAfter !== undefined
                      ? ` (${node.tokensBefore} -> ${node.tokensAfter})`
                      : ''}
                  </span>
                ) : null}
                {row.isBranchSummary ? (
                  <span
                    className="gag-badge gag-badge-info"
                    data-branch-summary-badge="true"
                  >
                    {t('Branch summary')}
                  </span>
                ) : null}
              </span>

              {node.usageTokens !== undefined ? (
                <span className="gag-badge gag-tabular">{node.usageTokens} tok</span>
              ) : null}
            </div>

            <div className="gag-card-body" style={{ fontSize: 'var(--gag-text-xs)' }}>
              <div>{preview}</div>
              <div style={{ display: 'flex', gap: '6px' }}>
                <button
                  type="button"
                  className="gag-btn gag-btn-sm"
                  data-switch-branch={node.id}
                  onClick={() => onSwitchBranch(node.id)}
                >
                  {t('Switch branch')}
                </button>
                {onForkFromNode ? (
                  <button
                    type="button"
                    className="gag-btn gag-btn-sm"
                    disabled={!canEdit}
                    data-fork-node={node.id}
                    onClick={() => onForkFromNode(node.id)}
                  >
                    {t('Fork from here')}
                  </button>
                ) : null}
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}
