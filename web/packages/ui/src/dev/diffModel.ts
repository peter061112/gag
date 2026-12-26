export const DIFF_SPLIT_MIN_WIDTH = 680;
export const DIFF_ROW_HEIGHT_PX = 20;
export const DIFF_MAX_VIRTUAL_ROWS = 80;
export const DIFF_DEFAULT_VIEWPORT_HEIGHT = 480;
export const DIFF_DEFAULT_OVERSCAN = 8;

export type DiffFileStatus = 'A' | 'M' | 'D' | 'R';
export type ReviewDecision = 'pending' | 'accepted' | 'rejected';

export interface DiffLine {
  kind: 'context' | 'add' | 'del';
  oldLine?: number;
  newLine?: number;
  text: string;
}

export interface DiffHunk {
  id: string;
  header: string;
  oldStart: number;
  newStart: number;
  lines: readonly DiffLine[];
  decision?: ReviewDecision;
}

export interface DiffConflictBlock {
  id: string;
  filePath: string;
  ours: string;
  base?: string;
  theirs: string;
}

export interface DiffFile {
  path: string;
  oldPath?: string;
  status: DiffFileStatus;
  binary?: boolean;
  oversizedLine?: boolean;
  hunks: readonly DiffHunk[];
  conflicts?: readonly DiffConflictBlock[];
  decision?: ReviewDecision;
}

export interface WorkspaceDiffSummary {
  fileCount: number;
  additions: number;
  deletions: number;
}

export function summarizeWorkspaceDiff(
  files: readonly DiffFile[],
): WorkspaceDiffSummary {
  let additions = 0;
  let deletions = 0;
  for (const file of files) {
    for (const hunk of file.hunks) {
      for (const line of hunk.lines) {
        if (line.kind === 'add') additions += 1;
        else if (line.kind === 'del') deletions += 1;
      }
    }
  }
  return { fileCount: files.length, additions, deletions };
}

export interface WordDiffToken {
  text: string;
  changed: boolean;
}

/**
 * Lightweight word/character prefix-suffix inline diff for changed line pairs.
 */
export function computeWordDiff(
  oldText: string,
  newText: string,
): { oldTokens: WordDiffToken[]; newTokens: WordDiffToken[] } {
  let prefix = 0;
  const minLen = Math.min(oldText.length, newText.length);
  while (prefix < minLen && oldText[prefix] === newText[prefix]) {
    prefix += 1;
  }

  let suffix = 0;
  while (
    suffix < minLen - prefix &&
    oldText[oldText.length - 1 - suffix] === newText[newText.length - 1 - suffix]
  ) {
    suffix += 1;
  }

  const oldMid = oldText.slice(prefix, oldText.length - suffix);
  const newMid = newText.slice(prefix, newText.length - suffix);
  const pre = oldText.slice(0, prefix);
  const post = suffix > 0 ? oldText.slice(oldText.length - suffix) : '';

  const build = (mid: string): WordDiffToken[] => {
    const out: WordDiffToken[] = [];
    if (pre) out.push({ text: pre, changed: false });
    if (mid) out.push({ text: mid, changed: true });
    if (post) out.push({ text: post, changed: false });
    return out;
  };

  return { oldTokens: build(oldMid), newTokens: build(newMid) };
}

export type FlattenedDiffRow =
  | {
      type: 'hunk-header';
      key: string;
      hunkId: string;
      header: string;
      decision: ReviewDecision;
    }
  | {
      type: 'line';
      key: string;
      hunkId: string;
      line: DiffLine;
    }
  | {
      type: 'fold';
      key: string;
      foldId: string;
      hiddenCount: number;
    };

export interface FlattenDiffOptions {
  collapseThreshold?: number;
  keepContext?: number;
  expandedFoldIds?: ReadonlySet<string>;
}

/**
 * Flattens file hunks into renderable rows, collapsing contiguous unchanged
 * context runs > `collapseThreshold` (default 6, keeping 3 head & 3 tail).
 */
export function flattenDiffRows(
  file: DiffFile,
  options: FlattenDiffOptions = {},
): FlattenedDiffRow[] {
  const collapseThreshold = options.collapseThreshold ?? 6;
  const keepContext = options.keepContext ?? 3;
  const expandedFolds = options.expandedFoldIds ?? new Set<string>();

  const rows: FlattenedDiffRow[] = [];

  for (const hunk of file.hunks) {
    rows.push({
      type: 'hunk-header',
      key: `${file.path}::${hunk.id}::hdr`,
      hunkId: hunk.id,
      header: hunk.header,
      decision: hunk.decision ?? 'pending',
    });

    let i = 0;
    while (i < hunk.lines.length) {
      const line = hunk.lines[i]!;
      if (line.kind !== 'context') {
        rows.push({
          type: 'line',
          key: `${file.path}::${hunk.id}::${i}`,
          hunkId: hunk.id,
          line,
        });
        i += 1;
        continue;
      }

      // Measure contiguous context run
      let runEnd = i;
      while (runEnd < hunk.lines.length && hunk.lines[runEnd]!.kind === 'context') {
        runEnd += 1;
      }
      const runLen = runEnd - i;
      const foldId = `${file.path}::${hunk.id}::fold::${i}`;

      if (runLen > collapseThreshold && !expandedFolds.has(foldId)) {
        const headEnd = i + keepContext;
        const tailStart = runEnd - keepContext;
        for (let k = i; k < headEnd; k += 1) {
          rows.push({
            type: 'line',
            key: `${file.path}::${hunk.id}::${k}`,
            hunkId: hunk.id,
            line: hunk.lines[k]!,
          });
        }
        rows.push({
          type: 'fold',
          key: foldId,
          foldId,
          hiddenCount: tailStart - headEnd,
        });
        for (let k = tailStart; k < runEnd; k += 1) {
          rows.push({
            type: 'line',
            key: `${file.path}::${hunk.id}::${k}`,
            hunkId: hunk.id,
            line: hunk.lines[k]!,
          });
        }
      } else {
        for (let k = i; k < runEnd; k += 1) {
          rows.push({
            type: 'line',
            key: `${file.path}::${hunk.id}::${k}`,
            hunkId: hunk.id,
            line: hunk.lines[k]!,
          });
        }
      }

      i = runEnd;
    }
  }

  return rows;
}

export interface VirtualWindow {
  startIndex: number;
  endIndex: number;
  topSpacerPx: number;
  bottomSpacerPx: number;
  totalHeightPx: number;
  visibleCount: number;
}

/**
 * Deterministic windowed virtualization calculator guaranteeing
 * `visibleCount <= maxRenderedRows` (default 80) even on 10,000+ line diffs
 * (FUN-147 §2.3 & G-06).
 */
export function computeVirtualWindow(
  totalRows: number,
  scrollTop: number,
  viewportHeight = DIFF_DEFAULT_VIEWPORT_HEIGHT,
  rowHeight = DIFF_ROW_HEIGHT_PX,
  overscan = DIFF_DEFAULT_OVERSCAN,
  maxRenderedRows = DIFF_MAX_VIRTUAL_ROWS,
): VirtualWindow {
  if (totalRows <= 0) {
    return {
      startIndex: 0,
      endIndex: 0,
      topSpacerPx: 0,
      bottomSpacerPx: 0,
      totalHeightPx: 0,
      visibleCount: 0,
    };
  }
  const safeRowHeight = Math.max(1, rowHeight);
  const firstVisible = Math.max(0, Math.floor(Math.max(0, scrollTop) / safeRowHeight));
  const viewportRows = Math.max(1, Math.ceil(Math.max(safeRowHeight, viewportHeight) / safeRowHeight));

  const startIndex = Math.max(0, firstVisible - overscan);
  const rawEnd = Math.min(totalRows, firstVisible + viewportRows + overscan);
  const endIndex = Math.min(rawEnd, startIndex + maxRenderedRows);

  return {
    startIndex,
    endIndex,
    topSpacerPx: startIndex * safeRowHeight,
    bottomSpacerPx: Math.max(0, (totalRows - endIndex) * safeRowHeight),
    totalHeightPx: totalRows * safeRowHeight,
    visibleCount: endIndex - startIndex,
  };
}
