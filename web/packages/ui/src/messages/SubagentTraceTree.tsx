import { useMemo, useState } from 'react';
import type { StepUpdatePayload, SubagentUpdatePayload } from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconBranch, IconChevronDown, IconChevronRight, IconStop } from '../icons.js';

export interface SubagentScriptRecord {
  command: string;
  exitCode: number;
  durationMs?: number;
}

export interface SubagentSubmitSummary {
  conclusion: string;
  referencedFiles?: readonly string[];
  evidence?: readonly string[];
}

export interface SubagentTraceNode extends SubagentUpdatePayload {
  steps?: readonly StepUpdatePayload[];
  scripts?: readonly SubagentScriptRecord[];
  submitSummary?: SubagentSubmitSummary;
}

interface TreeBranch {
  node: SubagentTraceNode;
  children: TreeBranch[];
}

export function buildSubagentTree(nodes: readonly SubagentTraceNode[]): TreeBranch[] {
  const byId = new Map<string, TreeBranch>();
  for (const node of nodes) {
    byId.set(node.subagent_id, { node, children: [] });
  }
  const roots: TreeBranch[] = [];
  for (const branch of byId.values()) {
    const parentId = branch.node.parent_agent_id;
    const parent = parentId ? byId.get(parentId) : undefined;
    if (parent && parent !== branch) {
      parent.children.push(branch);
    } else {
      roots.push(branch);
    }
  }
  return roots;
}

export interface SubagentTraceTreeProps {
  nodes: readonly SubagentTraceNode[];
  canEdit?: boolean;
  onCancelSubagent?: (subagentId: string) => void;
  defaultExpandAll?: boolean;
}

/**
 * Nested Subagent execution tree grouped by `parent_agent_id`, displaying
 * canonical isolation badges (`lightweight`, `isolated` + `isolation_backend`,
 * `remote`), steps, temp-dir script exit codes, Cache Hit %, expandable
 * `submit_summary` evidence card, and single-node `CancelSubagent` control
 * (FUN-124 §4.2.3 & FUN-123 §3.3.1).
 */
export function SubagentTraceTree({
  nodes,
  canEdit = true,
  onCancelSubagent,
  defaultExpandAll = true,
}: SubagentTraceTreeProps) {
  const t = useGagT();
  const roots = useMemo(() => buildSubagentTree(nodes), [nodes]);
  const [collapsedIds, setCollapsedIds] = useState<Set<string>>(() => new Set());
  const [expandedEvidenceIds, setExpandedEvidenceIds] = useState<Set<string>>(
    () => new Set(defaultExpandAll ? nodes.map((n) => n.subagent_id) : []),
  );

  if (nodes.length === 0) {
    return <div className="gag-state-box">{t('No data available')}</div>;
  }

  function toggleCollapse(id: string) {
    setCollapsedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleEvidence(id: string) {
    setExpandedEvidenceIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function renderBranch(branch: TreeBranch, depth: number) {
    const { node, children } = branch;
    const isCollapsed = collapsedIds.has(node.subagent_id);
    const evidenceOpen = expandedEvidenceIds.has(node.subagent_id);
    const isRunning =
      node.status === 'running' || node.status === 'streaming' || node.status === 'in_progress';

    return (
      <div
        key={node.subagent_id}
        style={{ marginLeft: depth > 0 ? '16px' : '0', marginTop: depth > 0 ? '8px' : '0' }}
        data-subagent-node={node.subagent_id}
        data-subagent-isolation={node.isolation}
        data-subagent-backend={node.isolation_backend ?? ''}
      >
        <div className="gag-card">
          <div className="gag-card-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
              <button
                type="button"
                className="gag-btn gag-btn-ghost gag-btn-sm"
                aria-label={isCollapsed ? t('Expand') : t('Collapse')}
                aria-expanded={!isCollapsed}
                onClick={() => toggleCollapse(node.subagent_id)}
              >
                {isCollapsed ? (
                  <IconChevronRight size={14} />
                ) : (
                  <IconChevronDown size={14} />
                )}
              </button>
              <IconBranch size={14} />
              <strong>{node.name ?? node.role ?? node.subagent_id}</strong>

              {/* Canonical isolation badge + backend sub-badge */}
              <span className="gag-badge gag-badge-info" data-isolation-badge={node.isolation}>
                {node.isolation}
                {node.isolation === 'isolated' && node.isolation_backend
                  ? `:${node.isolation_backend}`
                  : ''}
              </span>

              <span className="gag-badge">{node.status}</span>

              {node.cache_hit_ratio !== undefined ? (
                <span className="gag-badge gag-tabular" data-subagent-cache-hit="true">
                  {t('Cache hit rate')}: {(node.cache_hit_ratio * 100).toFixed(1)}%
                </span>
              ) : null}

              {node.duration_ms !== undefined ? (
                <span className="gag-tabular" style={{ fontSize: 'var(--gag-text-xs)' }}>
                  {(node.duration_ms / 1000).toFixed(2)}s
                </span>
              ) : null}
            </div>

            {isRunning && onCancelSubagent ? (
              <button
                type="button"
                className="gag-btn gag-btn-danger gag-btn-sm"
                disabled={!canEdit}
                data-cancel-subagent={node.subagent_id}
                onClick={() => onCancelSubagent(node.subagent_id)}
              >
                <IconStop size={12} />
                <span>{t('Cancel subagent')}</span>
              </button>
            ) : null}
          </div>

          {!isCollapsed ? (
            <div className="gag-card-body" style={{ fontSize: 'var(--gag-text-xs)' }}>
              {node.steps && node.steps.length > 0 ? (
                <div data-subagent-steps="true">
                  <strong>
                    {t('Steps')} ({node.steps.length})
                  </strong>
                  <ul style={{ margin: '4px 0 0', paddingLeft: '18px' }}>
                    {node.steps.map((step, sIdx) => (
                      <li key={step.step_id ?? sIdx}>
                        {step.tool_name ?? step.step_id} — {step.status ?? 'ok'}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}

              {node.scripts && node.scripts.length > 0 ? (
                <div data-subagent-scripts="true">
                  <strong>Scripts</strong>
                  {node.scripts.map((scr, idx) => (
                    <div
                      key={idx}
                      style={{ display: 'flex', justifyContent: 'space-between', gap: '8px' }}
                    >
                      <code style={{ fontFamily: 'var(--gag-font-mono)' }}>{scr.command}</code>
                      <span
                        className={
                          scr.exitCode === 0
                            ? 'gag-badge gag-badge-success'
                            : 'gag-badge gag-badge-danger'
                        }
                      >
                        exit {scr.exitCode}
                      </span>
                    </div>
                  ))}
                </div>
              ) : null}

              {node.submitSummary || node.summary ? (
                <div className="gag-card" data-submit-summary-card={node.subagent_id}>
                  <button
                    type="button"
                    className="gag-card-header"
                    style={{ border: 'none', width: '100%', cursor: 'pointer' }}
                    aria-expanded={evidenceOpen}
                    onClick={() => toggleEvidence(node.subagent_id)}
                  >
                    <span>submit_summary</span>
                    <span>{evidenceOpen ? t('Collapse') : t('Expand')}</span>
                  </button>
                  {evidenceOpen ? (
                    <div className="gag-card-body">
                      <div>{node.submitSummary?.conclusion ?? node.summary}</div>
                      {node.submitSummary?.referencedFiles &&
                      node.submitSummary.referencedFiles.length > 0 ? (
                        <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
                          {node.submitSummary.referencedFiles.map((file) => (
                            <code key={file} className="gag-chip">
                              {file}
                            </code>
                          ))}
                        </div>
                      ) : null}
                      {node.submitSummary?.evidence &&
                      node.submitSummary.evidence.length > 0 ? (
                        <ul style={{ margin: 0, paddingLeft: '18px' }}>
                          {node.submitSummary.evidence.map((ev, eIdx) => (
                            <li key={eIdx}>{ev}</li>
                          ))}
                        </ul>
                      ) : null}
                    </div>
                  ) : null}
                </div>
              ) : null}
            </div>
          ) : null}
        </div>

        {!isCollapsed && children.map((child) => renderBranch(child, depth + 1))}
      </div>
    );
  }

  return (
    <div
      data-subagent-trace-tree="true"
      style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}
    >
      {roots.map((root) => renderBranch(root, 0))}
    </div>
  );
}
