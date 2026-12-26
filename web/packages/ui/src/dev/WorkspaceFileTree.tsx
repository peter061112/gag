import { useMemo, useState, type KeyboardEvent } from 'react';
import { useGagT } from '../i18n.js';
import {
  IconChevronDown,
  IconChevronRight,
  IconFile,
  IconFolder,
  IconRefresh,
  IconSearch,
} from '../icons.js';
import {
  buildFileTreeIndex,
  filterFileTreeIndex,
  type FileChangeStatus,
  type FileLineJumpTarget,
  type FileTreeNode,
} from './fileTreeIndex.js';

export interface WorkspaceFileTreeProps {
  nodes: readonly FileTreeNode[];
  selectedPath?: string | null;
  highlightedTarget?: FileLineJumpTarget | null;
  initialExpandedPaths?: readonly string[];
  initialFilter?: string;
  onLoadChildren?: (dirPath: string) => Promise<FileTreeNode[]>;
  onSelectFile?: (path: string, target?: FileLineJumpTarget) => void;
}

const STATUS_LABEL_KEY: Record<FileChangeStatus, string> = {
  M: 'Modified',
  A: 'Added',
  D: 'Deleted',
  '?': 'Untracked',
};

const STATUS_BADGE_CLASS: Record<FileChangeStatus, string> = {
  M: 'gag-badge gag-badge-warning',
  A: 'gag-badge gag-badge-success',
  D: 'gag-badge gag-badge-danger',
  '?': 'gag-badge',
};

/**
 * WAI-ARIA TreeView WorkspaceFileTree with lazy directory loading micro-states
 * (loading/empty/error/retry), M/A/D/? badges + collapsed dir dirty dots,
 * < 50ms path filtering over 2,000 nodes, Arrow/Home/End/Enter keyboard nav,
 * and `file:line` jump highlighting (FUN-147 §3).
 */
export function WorkspaceFileTree({
  nodes,
  selectedPath = null,
  highlightedTarget = null,
  initialExpandedPaths = [],
  initialFilter = '',
  onLoadChildren,
  onSelectFile,
}: WorkspaceFileTreeProps) {
  const t = useGagT();
  const [filterText, setFilterText] = useState(initialFilter);
  const [expandedPaths, setExpandedPaths] = useState<Set<string>>(
    () => new Set(initialExpandedPaths),
  );
  const [loadedChildren, setLoadedChildren] = useState<
    Record<string, FileTreeNode[]>
  >({});
  const [dirStatus, setDirStatus] = useState<
    Record<string, 'loading' | 'loaded' | 'empty' | 'error'>
  >({});
  const [focusedPath, setFocusedPath] = useState<string | null>(selectedPath);

  // Merge lazily loaded children into tree
  const mergedNodes = useMemo(() => {
    function attach(list: readonly FileTreeNode[]): FileTreeNode[] {
      return list.map((node) => {
        if (node.kind !== 'dir') return node;
        const dynamicKids = loadedChildren[node.path];
        const children = dynamicKids ?? node.children;
        return {
          ...node,
          children: children ? attach(children) : undefined,
        };
      });
    }
    return attach(nodes);
  }, [nodes, loadedChildren]);

  const index = useMemo(() => buildFileTreeIndex(mergedNodes), [mergedNodes]);
  const filterResult = useMemo(
    () => filterFileTreeIndex(index, filterText),
    [index, filterText],
  );

  const effectiveExpanded = useMemo(() => {
    const set = new Set(expandedPaths);
    for (const p of filterResult.autoExpandPaths) {
      set.add(p);
    }
    if (highlightedTarget) {
      const parts = highlightedTarget.path.split('/');
      for (let i = 1; i < parts.length; i += 1) {
        set.add(parts.slice(0, i).join('/'));
      }
    }
    return set;
  }, [expandedPaths, filterResult.autoExpandPaths, highlightedTarget]);

  const visibleEntries = useMemo(() => {
    return index.entries.filter((entry) => {
      if (!filterResult.visiblePaths.has(entry.node.path)) {
        return false;
      }
      for (const anc of entry.ancestors) {
        if (!effectiveExpanded.has(anc)) {
          return false;
        }
      }
      return true;
    });
  }, [index.entries, filterResult.visiblePaths, effectiveExpanded]);

  async function expandDirectory(dirPath: string, node: FileTreeNode) {
    setExpandedPaths((prev) => new Set([...prev, dirPath]));
    if (
      onLoadChildren &&
      !node.children &&
      !loadedChildren[dirPath] &&
      dirStatus[dirPath] !== 'loading'
    ) {
      setDirStatus((prev) => ({ ...prev, [dirPath]: 'loading' }));
      try {
        const children = await onLoadChildren(dirPath);
        setLoadedChildren((prev) => ({ ...prev, [dirPath]: children }));
        setDirStatus((prev) => ({
          ...prev,
          [dirPath]: children.length === 0 ? 'empty' : 'loaded',
        }));
      } catch {
        setDirStatus((prev) => ({ ...prev, [dirPath]: 'error' }));
      }
    }
  }

  function toggleDirectory(node: FileTreeNode) {
    if (effectiveExpanded.has(node.path)) {
      setExpandedPaths((prev) => {
        const next = new Set(prev);
        next.delete(node.path);
        return next;
      });
    } else {
      void expandDirectory(node.path, node);
    }
  }

  function handleTreeKeyDown(
    event: KeyboardEvent<HTMLDivElement>,
    entryIdx: number,
  ) {
    const current = visibleEntries[entryIdx];
    if (!current) return;

    if (event.key === 'ArrowDown') {
      event.preventDefault();
      const next = visibleEntries[Math.min(visibleEntries.length - 1, entryIdx + 1)];
      if (next) setFocusedPath(next.node.path);
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      const prev = visibleEntries[Math.max(0, entryIdx - 1)];
      if (prev) setFocusedPath(prev.node.path);
    } else if (event.key === 'Home') {
      event.preventDefault();
      const first = visibleEntries[0];
      if (first) setFocusedPath(first.node.path);
    } else if (event.key === 'End') {
      event.preventDefault();
      const last = visibleEntries[visibleEntries.length - 1];
      if (last) setFocusedPath(last.node.path);
    } else if (event.key === 'ArrowRight' && current.node.kind === 'dir') {
      event.preventDefault();
      if (!effectiveExpanded.has(current.node.path)) {
        void expandDirectory(current.node.path, current.node);
      }
    } else if (event.key === 'ArrowLeft') {
      event.preventDefault();
      if (current.node.kind === 'dir' && effectiveExpanded.has(current.node.path)) {
        toggleDirectory(current.node);
      } else if (current.ancestors.length > 0) {
        setFocusedPath(current.ancestors[current.ancestors.length - 1]!);
      }
    } else if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      if (current.node.kind === 'dir') {
        toggleDirectory(current.node);
      } else {
        onSelectFile?.(current.node.path);
      }
    }
  }

  return (
    <div
      className="gag-card"
      data-workspace-file-tree="true"
      style={{ display: 'flex', flexDirection: 'column' }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: '6px',
          padding: '8px',
          borderBottom: '1px solid var(--gag-line-subtle)',
        }}
      >
        <IconSearch size={14} />
        <input
          className="gag-input"
          type="search"
          aria-label={t('Filter files...')}
          placeholder={t('Filter files...')}
          value={filterText}
          onChange={(e) => setFilterText(e.target.value)}
        />
      </div>

      {highlightedTarget ? (
        <div
          className="gag-banner gag-banner-info"
          data-file-line-highlight={`${highlightedTarget.path}:${highlightedTarget.lineStart ?? ''}`}
        >
          <span style={{ fontFamily: 'var(--gag-font-mono)', fontSize: 'var(--gag-text-xs)' }}>
            {highlightedTarget.path}
            {highlightedTarget.lineStart !== undefined
              ? `:L${highlightedTarget.lineStart}${
                  highlightedTarget.lineEnd &&
                  highlightedTarget.lineEnd !== highlightedTarget.lineStart
                    ? `-L${highlightedTarget.lineEnd}`
                    : ''
                }`
              : ''}
          </span>
        </div>
      ) : null}

      <div
        role="tree"
        aria-label={t('Workspace')}
        style={{ padding: '6px', maxHeight: '400px', overflowY: 'auto' }}
      >
        {visibleEntries.length === 0 ? (
          <div className="gag-state-box">{t('No data available')}</div>
        ) : (
          visibleEntries.map((entry, idx) => {
            const { node, depth, hasDirtyDescendant } = entry;
            const isDir = node.kind === 'dir';
            const isExpanded = isDir && effectiveExpanded.has(node.path);
            const isSelected =
              selectedPath === node.path || highlightedTarget?.path === node.path;
            const isFocusable =
              focusedPath === node.path || (!focusedPath && idx === 0);
            const lazyState = dirStatus[node.path];

            return (
              <div key={node.path}>
                <div
                  role="treeitem"
                  aria-expanded={isDir ? isExpanded : undefined}
                  aria-selected={isSelected}
                  aria-level={depth + 1}
                  tabIndex={isFocusable ? 0 : -1}
                  data-tree-path={node.path}
                  data-tree-kind={node.kind}
                  data-tree-highlighted={
                    highlightedTarget?.path === node.path ? 'true' : 'false'
                  }
                  onFocus={() => setFocusedPath(node.path)}
                  onKeyDown={(e) => handleTreeKeyDown(e, idx)}
                  onClick={() => {
                    setFocusedPath(node.path);
                    if (isDir) {
                      toggleDirectory(node);
                    } else {
                      onSelectFile?.(node.path);
                    }
                  }}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: '6px',
                    padding: '4px 8px',
                    paddingLeft: `${8 + depth * 16}px`,
                    borderRadius: 'var(--gag-radius-xs)',
                    cursor: 'pointer',
                    background: isSelected
                      ? 'var(--gag-ai-accent-soft)'
                      : 'transparent',
                  }}
                >
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
                    {isDir ? (
                      isExpanded ? (
                        <IconChevronDown size={12} />
                      ) : (
                        <IconChevronRight size={12} />
                      )
                    ) : (
                      <span style={{ width: '12px', display: 'inline-block' }} />
                    )}
                    {isDir ? <IconFolder size={14} /> : <IconFile size={14} />}
                    <span style={{ fontSize: 'var(--gag-text-sm)' }}>
                      {node.name}
                    </span>
                    {isDir && !isExpanded && hasDirtyDescendant ? (
                      <span
                        className="gag-dot gag-dot-warning"
                        data-dirty-dir-dot={node.path}
                        aria-label={t('Modified')}
                      />
                    ) : null}
                  </span>

                  {node.status ? (
                    <span
                      className={STATUS_BADGE_CLASS[node.status]}
                      aria-label={t(STATUS_LABEL_KEY[node.status])}
                      data-file-status={node.status}
                    >
                      {node.status}
                    </span>
                  ) : null}
                </div>

                {isDir && isExpanded && lazyState === 'loading' ? (
                  <div
                    style={{ paddingLeft: `${28 + depth * 16}px`, fontSize: 'var(--gag-text-xs)' }}
                    role="status"
                  >
                    {t('Loading')}
                  </div>
                ) : null}
                {isDir && isExpanded && lazyState === 'empty' ? (
                  <div
                    style={{
                      paddingLeft: `${28 + depth * 16}px`,
                      fontSize: 'var(--gag-text-xs)',
                      color: 'var(--gag-text-3)',
                    }}
                  >
                    {t('No data available')}
                  </div>
                ) : null}
                {isDir && isExpanded && lazyState === 'error' ? (
                  <div
                    style={{
                      paddingLeft: `${28 + depth * 16}px`,
                      display: 'flex',
                      alignItems: 'center',
                      gap: '6px',
                    }}
                    role="alert"
                  >
                    <span style={{ color: 'var(--gag-danger)', fontSize: 'var(--gag-text-xs)' }}>
                      {t('Something went wrong')}
                    </span>
                    <button
                      type="button"
                      className="gag-btn gag-btn-sm"
                      onClick={() => void expandDirectory(node.path, node)}
                    >
                      <IconRefresh size={12} />
                      <span>{t('Retry')}</span>
                    </button>
                  </div>
                ) : null}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
