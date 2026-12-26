import { isSafeRelativePath } from '@gag/ui-core';

export type FileChangeStatus = 'M' | 'A' | 'D' | '?';

export interface FileTreeNode {
  path: string;
  name: string;
  kind: 'file' | 'dir';
  status?: FileChangeStatus;
  hasChildren?: boolean;
  children?: readonly FileTreeNode[];
}

export interface IndexedFileEntry {
  node: FileTreeNode;
  lowerPath: string;
  ancestors: readonly string[];
  depth: number;
  hasDirtyDescendant: boolean;
}

export interface FileTreeIndex {
  entries: readonly IndexedFileEntry[];
  dirtyDirPaths: ReadonlySet<string>;
}

/**
 * Builds a pre-normalized path index supporting < 50ms filtering over 2,000+
 * nodes and O(1) dirty-descendant lookup for collapsed directories (FUN-147 §3).
 */
export function buildFileTreeIndex(
  roots: readonly FileTreeNode[],
): FileTreeIndex {
  const entries: IndexedFileEntry[] = [];
  const dirtyDirPaths = new Set<string>();

  function visit(
    nodes: readonly FileTreeNode[],
    ancestors: readonly string[],
    depth: number,
  ): boolean {
    let anyDirty = false;
    for (const node of nodes) {
      let subtreeDirty = Boolean(node.status);
      const nextAncestors = [...ancestors, node.path];
      const entryIdx = entries.length;
      entries.push({
        node,
        lowerPath: node.path.toLowerCase(),
        ancestors,
        depth,
        hasDirtyDescendant: false,
      });

      if (node.kind === 'dir' && node.children && node.children.length > 0) {
        const childDirty = visit(node.children, nextAncestors, depth + 1);
        if (childDirty) {
          subtreeDirty = true;
          dirtyDirPaths.add(node.path);
          entries[entryIdx]!.hasDirtyDescendant = true;
        }
      }

      if (subtreeDirty) {
        anyDirty = true;
      }
    }
    return anyDirty;
  }

  visit(roots, [], 0);
  return { entries, dirtyDirPaths };
}

export interface FileTreeFilterResult {
  matchedPaths: Set<string>;
  visiblePaths: Set<string>;
  autoExpandPaths: Set<string>;
  matchRanges: Map<string, readonly [number, number]>;
}

export function filterFileTreeIndex(
  index: FileTreeIndex,
  rawQuery: string,
): FileTreeFilterResult {
  const query = rawQuery.trim().toLowerCase();
  const matchedPaths = new Set<string>();
  const visiblePaths = new Set<string>();
  const autoExpandPaths = new Set<string>();
  const matchRanges = new Map<string, readonly [number, number]>();

  if (query.length === 0) {
    for (const entry of index.entries) {
      visiblePaths.add(entry.node.path);
    }
    return { matchedPaths, visiblePaths, autoExpandPaths, matchRanges };
  }

  for (const entry of index.entries) {
    const pos = entry.lowerPath.indexOf(query);
    if (pos >= 0) {
      matchedPaths.add(entry.node.path);
      visiblePaths.add(entry.node.path);
      matchRanges.set(entry.node.path, [pos, pos + query.length]);
      for (const anc of entry.ancestors) {
        visiblePaths.add(anc);
        autoExpandPaths.add(anc);
      }
    }
  }

  return { matchedPaths, visiblePaths, autoExpandPaths, matchRanges };
}

export interface FileLineJumpTarget {
  path: string;
  lineStart?: number;
  lineEnd?: number;
}

/**
 * Parses `path:L42-L60`, `path:L42`, or `path:42` through `isSafeRelativePath`
 * (blocking `../`, `%2e%2e`, NUL bytes, and absolute paths).
 */
export function parseFileLineJump(spec: string): FileLineJumpTarget | null {
  const match = /^(.+?)(?::L?(\d+)(?:-L?(\d+))?)?$/.exec(spec.trim());
  if (!match) return null;
  const path = match[1]!;
  if (!isSafeRelativePath(path)) {
    return null;
  }
  const lineStart = match[2] ? Number(match[2]) : undefined;
  const lineEnd = match[3] ? Number(match[3]) : lineStart;
  return { path, lineStart, lineEnd };
}
