import type { StepUpdatePayload } from '@gag/ui-core';

export type DagNodeRole =
  | 'user'
  | 'assistant'
  | 'system'
  | 'compaction'
  | 'branch_summary';

export interface DagAttachmentMeta {
  id: string;
  name: string;
  mimeType?: string;
  url?: string;
}

export interface DagEntryNode {
  id: string;
  parentId: string | null;
  role: DagNodeRole;
  content: string;
  thinking?: string;
  toolSteps?: readonly StepUpdatePayload[];
  createdAt?: string;
  surfaceOp?: 'replace' | 'append';
  tokensBefore?: number;
  tokensAfter?: number;
  summary?: string;
  usageTokens?: number;
  attachments?: readonly DagAttachmentMeta[];
}

export interface SessionExportMeta {
  sessionId: string;
  title: string;
  exportedAt?: string;
  model?: string;
}

export interface SiblingBranchInfo {
  siblings: DagEntryNode[];
  index: number;
  total: number;
  prevId: string | null;
  nextId: string | null;
}

/**
 * Projects the linear active conversation path from root to `headId`.
 */
export function projectActiveBranch(
  nodes: readonly DagEntryNode[],
  headId: string | null,
): DagEntryNode[] {
  if (!headId || nodes.length === 0) {
    return [];
  }
  const byId = new Map<string, DagEntryNode>();
  for (const node of nodes) {
    byId.set(node.id, node);
  }
  const chain: DagEntryNode[] = [];
  const visited = new Set<string>();
  let cursor: string | null = headId;
  while (cursor && !visited.has(cursor)) {
    visited.add(cursor);
    const node = byId.get(cursor);
    if (!node) break;
    chain.push(node);
    cursor = node.parentId;
  }
  chain.reverse();
  return chain;
}

/**
 * Computes sibling branch order for `<BranchNavigator>` (`< 1 / 3 >`).
 */
export function getSiblingBranchInfo(
  nodes: readonly DagEntryNode[],
  nodeId: string,
): SiblingBranchInfo {
  const target = nodes.find((n) => n.id === nodeId);
  if (!target) {
    return { siblings: [], index: -1, total: 0, prevId: null, nextId: null };
  }
  const siblings = nodes.filter(
    (n) => n.parentId === target.parentId && n.role === target.role,
  );
  const index = siblings.findIndex((n) => n.id === nodeId);
  return {
    siblings,
    index,
    total: siblings.length,
    prevId: index > 0 ? (siblings[index - 1]?.id ?? null) : null,
    nextId:
      index >= 0 && index < siblings.length - 1
        ? (siblings[index + 1]?.id ?? null)
        : null,
  };
}

export interface DagLayoutRow {
  node: DagEntryNode;
  depth: number;
  column: number;
  isOnActivePath: boolean;
  isHead: boolean;
  isCompactionReplace: boolean;
  isBranchSummary: boolean;
}

/**
 * Pure headless DAG topology layout for `<SessionTreePanel>`.
 */
export function computeDagLayout(
  nodes: readonly DagEntryNode[],
  headId: string | null,
): DagLayoutRow[] {
  const activePath = projectActiveBranch(nodes, headId);
  const activeIds = new Set(activePath.map((n) => n.id));

  const childrenByParent = new Map<string | null, DagEntryNode[]>();
  for (const node of nodes) {
    const arr = childrenByParent.get(node.parentId) ?? [];
    arr.push(node);
    childrenByParent.set(node.parentId, arr);
  }

  const rows: DagLayoutRow[] = [];
  const visited = new Set<string>();

  function dfs(parentId: string | null, depth: number, baseCol: number): void {
    const kids = childrenByParent.get(parentId) ?? [];
    kids.forEach((node, idx) => {
      if (visited.has(node.id)) return;
      visited.add(node.id);
      const col = baseCol + idx;
      rows.push({
        node,
        depth,
        column: col,
        isOnActivePath: activeIds.has(node.id),
        isHead: node.id === headId,
        isCompactionReplace:
          node.role === 'compaction' && node.surfaceOp === 'replace',
        isBranchSummary: node.role === 'branch_summary',
      });
      dfs(node.id, depth + 1, col);
    });
  }

  dfs(null, 0, 0);
  return rows;
}

export interface MarkdownExportOptions {
  includeThinking?: boolean;
  includeToolSteps?: boolean;
}

/**
 * Lossless Markdown exporter consuming full authoritative node payloads
 * (never truncated at 64 KiB) along the active branch projection (FUN-148 §3.4).
 */
export function exportConversationMarkdown(
  meta: SessionExportMeta,
  nodes: readonly DagEntryNode[],
  headId: string | null,
  options: MarkdownExportOptions = {},
): string {
  const path = projectActiveBranch(nodes, headId);
  const lines: string[] = [
    `# ${meta.title || meta.sessionId}`,
    '',
    `- Session ID: \`${meta.sessionId}\``,
  ];
  if (meta.model) {
    lines.push(`- Model: \`${meta.model}\``);
  }
  if (meta.exportedAt) {
    lines.push(`- Exported At: ${meta.exportedAt}`);
  }
  lines.push('');

  for (const node of path) {
    lines.push(`## ${node.role.toUpperCase()} (${node.id})`);
    lines.push('');
    if (options.includeThinking && node.thinking) {
      lines.push('<details>');
      lines.push('<summary>Thinking</summary>');
      lines.push('');
      lines.push(node.thinking);
      lines.push('');
      lines.push('</details>');
      lines.push('');
    }
    if (options.includeToolSteps && node.toolSteps && node.toolSteps.length > 0) {
      lines.push('### Tool Steps');
      lines.push('');
      for (const step of node.toolSteps) {
        lines.push(
          `- \`${step.tool_name ?? step.step_id ?? 'tool'}\` (${step.status ?? 'ok'}): ${step.args_summary ?? ''}`,
        );
      }
      lines.push('');
    }
    // Authoritative full content without any 64KB slicing
    lines.push(node.content);
    lines.push('');
  }

  return lines.join('\n');
}

export interface ExportedConversationDagJson {
  version: 1;
  session_id: string;
  title: string;
  head_entry_id: string | null;
  exported_at: string;
  model?: string;
  nodes: readonly DagEntryNode[];
}

/**
 * Lossless versioned full DAG JSON exporter preserving all branches, parent
 * pointers, HEAD pointer, compaction replace boundaries, branch_summary nodes,
 * attachments, and authoritative > 64 KiB payloads (FUN-148 §3.4.2).
 */
export function exportConversationJSON(
  meta: SessionExportMeta,
  nodes: readonly DagEntryNode[],
  headId: string | null,
): string {
  const payload: ExportedConversationDagJson = {
    version: 1,
    session_id: meta.sessionId,
    title: meta.title,
    head_entry_id: headId,
    exported_at: meta.exportedAt ?? new Date().toISOString(),
    model: meta.model,
    nodes,
  };
  return JSON.stringify(payload, null, 2);
}
