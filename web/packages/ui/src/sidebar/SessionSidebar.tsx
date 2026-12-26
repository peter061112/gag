import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type PointerEvent,
} from 'react';
import {
  patchUrlState,
  type EscapeChain,
  type RouterAdapter,
  type WorkbenchEscapeLevel,
} from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import {
  IconArchive,
  IconClose,
  IconMore,
  IconPin,
  IconPlus,
  IconSearch,
  IconSidebar,
  IconStar,
  IconTrash,
} from '../icons.js';
import { GagPortal } from '../portal.js';
import { AutoArchiveDialog } from './AutoArchiveDialog.js';
import {
  SIDEBAR_DEFAULT_WIDTH,
  SIDEBAR_KEYBOARD_STEP,
  SIDEBAR_MAX_WIDTH,
  SIDEBAR_MIN_WIDTH,
  clampSidebarWidth,
  computeFacetParentState,
  countFacetHits,
  filterAndSortSessions,
  groupSessions,
  reorderManualSessions,
  tokenizeHighlight,
  validateSessionTitle,
  type AutoArchivePolicy,
  type SessionListItem,
  type SidebarFacetConfig,
  type SidebarQueryState,
  type SidebarSortMode,
} from './sidebarQuery.js';

export type SidebarCollapseMode = 'expanded' | 'rail' | 'hidden';

export interface TaxonomyCategoryOption {
  value: string;
  label: string;
}

export interface SessionSidebarProps {
  sessions: readonly SessionListItem[];
  activeSessionId?: string | null;
  facets?: readonly SidebarFacetConfig[];
  taxonomyOptions?: readonly TaxonomyCategoryOption[];
  initialWidth?: number;
  storageKey?: string;
  collapseMode?: SidebarCollapseMode;
  onCollapseModeChange?: (mode: SidebarCollapseMode) => void;
  narrowDrawer?: boolean;
  drawerOpen?: boolean;
  onDrawerClose?: () => void;
  canEdit?: boolean;
  nowMs?: number;
  router?: RouterAdapter;
  urlPrefix?: string;
  escapeChain?: EscapeChain<WorkbenchEscapeLevel>;
  undoDurationMs?: number;
  initialQuery?: Partial<SidebarQueryState>;
  initialDeleteModalIds?: readonly string[];
  initialRenameId?: string | null;
  initialTaxonomyMenuId?: string | null;
  onNewSession?: () => void;
  onSelectSession?: (sessionId: string) => void;
  onSelectMessageAnchor?: (sessionId: string, messageId: string) => void;
  onArchiveSessions?: (sessionIds: string[]) => void;
  onRestoreSessions?: (sessionIds: string[]) => void;
  onDeleteSessions?: (sessionIds: string[], options: { deleteShare: boolean }) => void;
  onRenameSession?: (sessionId: string, newTitle: string) => void;
  onTogglePin?: (sessionId: string, pinned: boolean) => void;
  onToggleStar?: (sessionId: string, starred: boolean) => void;
  onChangeTaxonomy?: (sessionId: string, category: string) => void;
  onReorderSessions?: (reordered: SessionListItem[]) => void;
  onAutoArchive?: (sessionIds: string[], policy: AutoArchivePolicy) => void;
}

function HighlightText({ text, query }: { text: string; query: string }) {
  const parts = tokenizeHighlight(text, query);
  return (
    <>
      {parts.map((part, idx) =>
        part.highlight ? (
          <mark key={idx} className="gag-mark">
            {part.text}
          </mark>
        ) : (
          <span key={idx}>{part.text}</span>
        ),
      )}
    </>
  );
}

function FacetParentCheckbox({
  checked,
  indeterminate,
  label,
  onChange,
}: {
  checked: boolean;
  indeterminate: boolean;
  label: string;
  onChange: () => void;
}) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  useEffect(() => {
    if (inputRef.current) {
      inputRef.current.indeterminate = indeterminate;
    }
  }, [indeterminate]);

  return (
    <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
      <input
        ref={inputRef}
        type="checkbox"
        checked={checked}
        aria-checked={indeterminate ? 'mixed' : checked}
        data-indeterminate={indeterminate ? 'true' : 'false'}
        onChange={onChange}
      />
      <span>{label}</span>
    </label>
  );
}

/**
 * Full-featured SessionSidebar covering FUN-123 §2:
 * resizable 220-420px, dual collapse + mobile modal drawer, URL ?q= sync,
 * pluggable facets with indeterminate parents, inline aria-pressed tags,
 * XSS-safe <mark> highlights, distinct emptyState vs noMatchState, 5-section
 * grouping with active-session anti-collapse, swipe/Shift/Ctrl/Space multi-select,
 * quick-archive 5s Undo toast, DnD + Alt+Arrow manual reorder, AutoArchiveDialog,
 * inline rename rejecting blank, role="menuitemradio" taxonomy picker, and
 * permanent delete confirmation modal with deleteShare checkbox.
 */
export function SessionSidebar({
  sessions,
  activeSessionId = null,
  facets = [],
  taxonomyOptions = [
    { value: 'general', label: '通用对话' },
    { value: 'code', label: '代码工程' },
    { value: 'incident', label: '故障排查' },
  ],
  initialWidth = SIDEBAR_DEFAULT_WIDTH,
  storageKey = 'gag.sidebar.width',
  collapseMode: controlledCollapseMode,
  onCollapseModeChange,
  narrowDrawer = false,
  drawerOpen = false,
  onDrawerClose,
  canEdit = true,
  nowMs,
  router,
  urlPrefix,
  escapeChain,
  undoDurationMs = 5000,
  initialQuery,
  initialDeleteModalIds,
  initialRenameId = null,
  initialTaxonomyMenuId = null,
  onNewSession,
  onSelectSession,
  onSelectMessageAnchor,
  onArchiveSessions,
  onRestoreSessions,
  onDeleteSessions,
  onRenameSession,
  onTogglePin,
  onToggleStar,
  onChangeTaxonomy,
  onReorderSessions,
  onAutoArchive,
}: SessionSidebarProps) {
  const t = useGagT();
  const [width, setWidth] = useState<number>(() => clampSidebarWidth(initialWidth));
  const [internalMode, setInternalMode] = useState<SidebarCollapseMode>('expanded');
  const collapseMode = controlledCollapseMode ?? internalMode;

  const [query, setQuery] = useState<SidebarQueryState>({
    q: initialQuery?.q ?? '',
    sort: initialQuery?.sort ?? 'recent',
    starredOnly: initialQuery?.starredOnly ?? false,
    tags: initialQuery?.tags ?? [],
    facets: initialQuery?.facets ?? {},
  });

  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(() => new Set());
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [lastSelectedIdx, setLastSelectedIdx] = useState<number | null>(null);
  const swipeSelectingRef = useRef<boolean>(false);

  const [undoState, setUndoState] = useState<{
    sessionIds: string[];
    expiresAt: number;
  } | null>(null);
  const [autoArchiveOpen, setAutoArchiveOpen] = useState(false);

  const [renamingId, setRenamingId] = useState<string | null>(initialRenameId);
  const [renameDraft, setRenameDraft] = useState('');
  const [renameError, setRenameError] = useState<string | null>(null);

  const [taxonomyMenuId, setTaxonomyMenuId] = useState<string | null>(
    initialTaxonomyMenuId,
  );
  const [deleteTargetIds, setDeleteTargetIds] = useState<string[]>(
    initialDeleteModalIds ? [...initialDeleteModalIds] : [],
  );
  const [deleteShare, setDeleteShare] = useState<boolean>(true);
  const [shareRevokedNotice, setShareRevokedNotice] = useState<boolean>(false);

  const [draggedId, setDraggedId] = useState<string | null>(null);
  const sidebarRef = useRef<HTMLElement | null>(null);

  const filtered = useMemo(
    () => filterAndSortSessions(sessions, query),
    [sessions, query],
  );

  const sections = useMemo(
    () =>
      groupSessions(filtered, {
        nowMs,
        activeSessionId,
        expandedGroups,
        sort: query.sort,
      }),
    [filtered, nowMs, activeSessionId, expandedGroups, query.sort],
  );

  const hasActiveFilters =
    query.q.trim().length > 0 ||
    query.starredOnly ||
    query.tags.length > 0 ||
    Object.values(query.facets).some((arr) => arr.length > 0);

  const isEmptyWorkspace = sessions.length === 0;
  const isNoMatch = sessions.length > 0 && filtered.length === 0;

  // Sync ?q= with router adapter when provided
  useEffect(() => {
    if (!router) {
      return;
    }
    const nextUrl = patchUrlState(
      router.getCurrentUrl(),
      { query: { q: query.q.trim() || null } },
      { prefix: urlPrefix },
    );
    if (nextUrl !== router.getCurrentUrl()) {
      router.replace(nextUrl);
    }
  }, [query.q, router, urlPrefix]);

  // Persist sidebar width when storage is available
  useEffect(() => {
    if (typeof window === 'undefined' || !storageKey) {
      return;
    }
    try {
      window.localStorage.setItem(storageKey, String(width));
    } catch {
      // ignore sandbox storage failures
    }
  }, [width, storageKey]);

  // EscapeChain registrations for selection, menu, dialog, drawer
  useEffect(() => {
    if (!escapeChain || selectedIds.size === 0) {
      return;
    }
    return escapeChain.register('selection', () => {
      setSelectedIds(new Set());
      return true;
    });
  }, [escapeChain, selectedIds.size]);

  useEffect(() => {
    if (!escapeChain || !taxonomyMenuId) {
      return;
    }
    return escapeChain.register('menu', () => {
      setTaxonomyMenuId(null);
      return true;
    });
  }, [escapeChain, taxonomyMenuId]);

  useEffect(() => {
    if (!escapeChain || deleteTargetIds.length === 0) {
      return;
    }
    return escapeChain.register('dialog', () => {
      setDeleteTargetIds([]);
      return true;
    });
  }, [escapeChain, deleteTargetIds.length]);

  useEffect(() => {
    if (!escapeChain || !narrowDrawer || !drawerOpen) {
      return;
    }
    return escapeChain.register('drawer', () => {
      onDrawerClose?.();
      return true;
    });
  }, [escapeChain, narrowDrawer, drawerOpen, onDrawerClose]);

  useEffect(() => {
    if (!undoState) {
      return;
    }
    const timer = setTimeout(() => {
      setUndoState(null);
    }, undoDurationMs);
    return () => clearTimeout(timer);
  }, [undoState, undoDurationMs]);

  function setCollapseMode(next: SidebarCollapseMode) {
    setInternalMode(next);
    onCollapseModeChange?.(next);
  }

  function toggleTag(tag: string) {
    setQuery((prev) => {
      const exists = prev.tags.includes(tag);
      return {
        ...prev,
        tags: exists ? prev.tags.filter((x) => x !== tag) : [...prev.tags, tag],
      };
    });
  }

  function toggleFacetValue(facetId: string, value: string) {
    setQuery((prev) => {
      const current = prev.facets[facetId] ?? [];
      const exists = current.includes(value);
      const nextVals = exists
        ? current.filter((v) => v !== value)
        : [...current, value];
      return {
        ...prev,
        facets: {
          ...prev.facets,
          [facetId]: nextVals,
        },
      };
    });
  }

  function toggleFacetGroup(facetId: string, childValues: readonly string[]) {
    setQuery((prev) => {
      const current = prev.facets[facetId] ?? [];
      const state = computeFacetParentState(current, childValues);
      const currentSet = new Set(current);
      if (state === 'checked') {
        for (const v of childValues) currentSet.delete(v);
      } else {
        for (const v of childValues) currentSet.add(v);
      }
      return {
        ...prev,
        facets: {
          ...prev.facets,
          [facetId]: Array.from(currentSet),
        },
      };
    });
  }

  function resetFilters() {
    setQuery((prev) => ({
      ...prev,
      q: '',
      starredOnly: false,
      tags: [],
      facets: {},
    }));
  }

  function handleQuickArchive(sessionIds: string[]) {
    if (!canEdit || sessionIds.length === 0) {
      return;
    }
    onArchiveSessions?.(sessionIds);
    setUndoState({
      sessionIds,
      expiresAt: Date.now() + undoDurationMs,
    });
    setSelectedIds(new Set());
  }

  function handleUndoArchive() {
    if (!undoState) {
      return;
    }
    onRestoreSessions?.(undoState.sessionIds);
    setUndoState(null);
  }

  function handleSelectRow(
    item: SessionListItem,
    index: number,
    opts: { shiftKey?: boolean; metaKey?: boolean; ctrlKey?: boolean },
  ) {
    if (opts.shiftKey && lastSelectedIdx !== null) {
      const start = Math.min(lastSelectedIdx, index);
      const end = Math.max(lastSelectedIdx, index);
      const next = new Set(selectedIds);
      for (let i = start; i <= end; i += 1) {
        const target = filtered[i];
        if (target) next.add(target.id);
      }
      setSelectedIds(next);
      return;
    }
    if (opts.metaKey || opts.ctrlKey) {
      const next = new Set(selectedIds);
      if (next.has(item.id)) next.delete(item.id);
      else next.add(item.id);
      setSelectedIds(next);
      setLastSelectedIdx(index);
      return;
    }
    onSelectSession?.(item.id);
    setLastSelectedIdx(index);
  }

  function handleManualMove(index: number, delta: -1 | 1) {
    if (!canEdit) {
      return;
    }
    const target = index + delta;
    if (target < 0 || target >= filtered.length) {
      return;
    }
    const reordered = reorderManualSessions(filtered, index, target);
    setQuery((prev) => ({ ...prev, sort: 'manual' }));
    onReorderSessions?.(reordered);
  }

  function startRename(item: SessionListItem) {
    if (!canEdit) {
      return;
    }
    setRenamingId(item.id);
    setRenameDraft(item.title);
    setRenameError(null);
  }

  function submitRename(sessionId: string) {
    const check = validateSessionTitle(renameDraft);
    if (!check.ok) {
      setRenameError(t('Title cannot be blank'));
      return;
    }
    setRenameError(null);
    setRenamingId(null);
    onRenameSession?.(sessionId, check.title);
  }

  function handleResizerKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === 'ArrowLeft') {
      event.preventDefault();
      setWidth((w) => clampSidebarWidth(w - SIDEBAR_KEYBOARD_STEP));
    } else if (event.key === 'ArrowRight') {
      event.preventDefault();
      setWidth((w) => clampSidebarWidth(w + SIDEBAR_KEYBOARD_STEP));
    } else if (event.key === 'Home') {
      event.preventDefault();
      setWidth(SIDEBAR_DEFAULT_WIDTH);
    }
  }

  function handleResizerPointerDown(event: PointerEvent<HTMLDivElement>) {
    const startX = event.clientX;
    const startWidth = width;
    const onMove = (moveEvent: globalThis.PointerEvent) => {
      setWidth(clampSidebarWidth(startWidth + (moveEvent.clientX - startX)));
    };
    const onUp = () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
  }

  const targetHasShareLink = deleteTargetIds.some((id) =>
    sessions.find((s) => s.id === id)?.hasShareLink,
  );

  if (collapseMode === 'hidden') {
    return (
      <aside
        className="gag-sidebar"
        data-sidebar-mode="hidden"
        aria-hidden="true"
        style={{ display: 'none' }}
        inert
      />
    );
  }

  if (collapseMode === 'rail') {
    return (
      <aside
        className="gag-sidebar gag-sidebar-rail"
        data-sidebar-mode="rail"
        aria-label={t('Sessions')}
      >
        <button
          type="button"
          className="gag-btn gag-btn-ghost gag-btn-icon"
          aria-label={t('Expand sidebar')}
          onClick={() => setCollapseMode('expanded')}
        >
          <IconSidebar size={16} />
        </button>
        {canEdit ? (
          <button
            type="button"
            className="gag-btn gag-btn-primary gag-btn-icon"
            aria-label={t('New session')}
            onClick={onNewSession}
          >
            <IconPlus size={16} />
          </button>
        ) : null}
      </aside>
    );
  }

  const content = (
    <aside
      ref={sidebarRef}
      className="gag-sidebar"
      style={{ width: `${width}px` }}
      aria-label={t('Sessions')}
      data-sidebar-mode="expanded"
      data-sidebar-width={width}
      onPointerUp={() => {
        swipeSelectingRef.current = false;
      }}
    >
      <div className="gag-sidebar-header">
        <strong>{t('Sessions')}</strong>
        <div style={{ display: 'flex', gap: '4px' }}>
          {canEdit ? (
            <button
              type="button"
              className="gag-btn gag-btn-sm gag-btn-primary"
              onClick={onNewSession}
              aria-label={t('New session')}
            >
              <IconPlus size={14} />
              <span>{t('New session')}</span>
            </button>
          ) : null}
          {canEdit ? (
            <button
              type="button"
              className="gag-btn gag-btn-ghost gag-btn-icon"
              aria-label={t('Auto archive')}
              onClick={() => setAutoArchiveOpen(true)}
            >
              <IconArchive size={15} />
            </button>
          ) : null}
          <button
            type="button"
            className="gag-btn gag-btn-ghost gag-btn-icon"
            aria-label={t('Collapse sidebar')}
            onClick={() =>
              narrowDrawer ? onDrawerClose?.() : setCollapseMode('rail')
            }
          >
            {narrowDrawer ? <IconClose size={15} /> : <IconSidebar size={15} />}
          </button>
        </div>
      </div>

      {/* Persistent search, sort & facet controls (kept stable in noMatchState) */}
      <div className="gag-sidebar-search" data-sidebar-controls="true">
        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
          <IconSearch size={14} />
          <input
            className="gag-input"
            type="search"
            aria-label={t('Search sessions')}
            placeholder={t('Search sessions')}
            value={query.q}
            onChange={(e) => setQuery((prev) => ({ ...prev, q: e.target.value }))}
          />
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
          <select
            className="gag-input"
            aria-label={t('Sort by recent')}
            value={query.sort}
            onChange={(e) =>
              setQuery((prev) => ({
                ...prev,
                sort: e.target.value as SidebarSortMode,
              }))
            }
          >
            <option value="recent">{t('Sort by recent')}</option>
            <option value="oldest">{t('Sort by oldest')}</option>
            <option value="manual">{t('Sort manually')}</option>
            <option value="type">{t('Group by type')}</option>
            <option value="intent">{t('Group by intent')}</option>
            <option value="project">{t('Group by project')}</option>
          </select>

          <button
            type="button"
            className="gag-chip"
            aria-pressed={query.starredOnly}
            onClick={() =>
              setQuery((prev) => ({ ...prev, starredOnly: !prev.starredOnly }))
            }
          >
            <IconStar size={12} />
            <span>{t('Starred only')}</span>
          </button>
        </div>

        {/* Pluggable facets with indeterminate parent checkboxes */}
        {facets.length > 0 ? (
          <div
            style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}
            data-sidebar-facets="true"
          >
            {facets.map((facet) => {
              const selected = query.facets[facet.id] ?? [];
              return (
                <fieldset
                  key={facet.id}
                  style={{
                    border: '1px solid var(--gag-line-subtle)',
                    borderRadius: 'var(--gag-radius-sm)',
                    padding: '6px 8px',
                    margin: 0,
                  }}
                >
                  <legend style={{ fontSize: 'var(--gag-text-xs)' }}>
                    {facet.label}
                  </legend>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                    {facet.options.map((opt) => {
                      if (opt.children && opt.children.length > 0) {
                        const childVals = opt.children.map((c) => c.value);
                        const parentState = computeFacetParentState(selected, childVals);
                        return (
                          <div key={opt.value}>
                            <FacetParentCheckbox
                              checked={parentState === 'checked'}
                              indeterminate={parentState === 'indeterminate'}
                              label={opt.label}
                              onChange={() => toggleFacetGroup(facet.id, childVals)}
                            />
                            <div
                              style={{
                                paddingLeft: '16px',
                                display: 'flex',
                                flexDirection: 'column',
                                gap: '2px',
                              }}
                            >
                              {opt.children.map((child) => {
                                const hits = countFacetHits(
                                  sessions,
                                  facet.id,
                                  child.value,
                                );
                                return (
                                  <label
                                    key={child.value}
                                    style={{
                                      display: 'flex',
                                      justifyContent: 'space-between',
                                      fontSize: 'var(--gag-text-xs)',
                                    }}
                                  >
                                    <span>
                                      <input
                                        type="checkbox"
                                        checked={selected.includes(child.value)}
                                        onChange={() =>
                                          toggleFacetValue(facet.id, child.value)
                                        }
                                      />{' '}
                                      {child.label}
                                    </span>
                                    <span className="gag-tabular">{hits}</span>
                                  </label>
                                );
                              })}
                            </div>
                          </div>
                        );
                      }
                      const hits = countFacetHits(sessions, facet.id, opt.value);
                      return (
                        <label
                          key={opt.value}
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            fontSize: 'var(--gag-text-xs)',
                          }}
                        >
                          <span>
                            <input
                              type="checkbox"
                              checked={selected.includes(opt.value)}
                              onChange={() => toggleFacetValue(facet.id, opt.value)}
                            />{' '}
                            {opt.label}
                          </span>
                          <span className="gag-tabular">{hits}</span>
                        </label>
                      );
                    })}
                  </div>
                </fieldset>
              );
            })}
          </div>
        ) : null}

        {/* Active filter chips bar */}
        {hasActiveFilters ? (
          <div
            style={{ display: 'flex', flexWrap: 'wrap', gap: '4px' }}
            data-active-filter-chips="true"
          >
            {query.q.trim() ? (
              <span className="gag-chip">
                <span>q: {query.q.trim()}</span>
                <button
                  type="button"
                  className="gag-btn gag-btn-ghost gag-btn-sm"
                  aria-label={`${t('Close')} q`}
                  onClick={() => setQuery((p) => ({ ...p, q: '' }))}
                >
                  ×
                </button>
              </span>
            ) : null}
            {query.tags.map((tag) => (
              <span key={tag} className="gag-chip">
                <span>#{tag}</span>
                <button
                  type="button"
                  className="gag-btn gag-btn-ghost gag-btn-sm"
                  aria-label={`${t('Close')} ${tag}`}
                  onClick={() => toggleTag(tag)}
                >
                  ×
                </button>
              </span>
            ))}
            {Object.entries(query.facets).flatMap(([fid, vals]) =>
              vals.map((val) => (
                <span key={`${fid}:${val}`} className="gag-chip">
                  <span>
                    {fid}:{val}
                  </span>
                  <button
                    type="button"
                    className="gag-btn gag-btn-ghost gag-btn-sm"
                    aria-label={`${t('Close')} ${val}`}
                    onClick={() => toggleFacetValue(fid, val)}
                  >
                    ×
                  </button>
                </span>
              )),
            )}
            <button
              type="button"
              className="gag-btn gag-btn-ghost gag-btn-sm"
              onClick={resetFilters}
              data-reset-all-filters="true"
            >
              {t('Reset all')}
            </button>
          </div>
        ) : null}
      </div>

      {/* Multi-select batch action bar */}
      {selectedIds.size > 0 ? (
        <div className="gag-banner" data-batch-action-bar="true">
          <span className="gag-tabular">
            {t('Selected {{count}}', { count: selectedIds.size })}
          </span>
          <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="gag-btn gag-btn-sm"
              onClick={() => setSelectedIds(new Set(filtered.map((s) => s.id)))}
            >
              {t('Select all filtered')}
            </button>
            {canEdit ? (
              <>
                <button
                  type="button"
                  className="gag-btn gag-btn-sm"
                  onClick={() => handleQuickArchive(Array.from(selectedIds))}
                >
                  {t('Archive')}
                </button>
                <button
                  type="button"
                  className="gag-btn gag-btn-sm"
                  onClick={() => {
                    onRestoreSessions?.(Array.from(selectedIds));
                    setSelectedIds(new Set());
                  }}
                >
                  {t('Restore')}
                </button>
                <button
                  type="button"
                  className="gag-btn gag-btn-danger gag-btn-sm"
                  onClick={() => setDeleteTargetIds(Array.from(selectedIds))}
                >
                  {t('Delete')}
                </button>
              </>
            ) : null}
          </div>
        </div>
      ) : null}

      {shareRevokedNotice ? (
        <div className="gag-banner gag-banner-info" role="status" data-share-revoked-echo="true">
          <span>{t('Share link revoked')}</span>
          <button
            type="button"
            className="gag-btn gag-btn-ghost gag-btn-sm"
            aria-label={t('Close')}
            onClick={() => setShareRevokedNotice(false)}
          >
            <IconClose size={12} />
          </button>
        </div>
      ) : null}

      {/* Session list / emptyState / noMatchState */}
      <div className="gag-sidebar-list">
        {isEmptyWorkspace ? (
          <div className="gag-state-box" data-sidebar-state="empty">
            <p>{t('No sessions yet')}</p>
            {canEdit ? (
              <button
                type="button"
                className="gag-btn gag-btn-primary"
                onClick={onNewSession}
              >
                <IconPlus size={14} />
                <span>{t('New session')}</span>
              </button>
            ) : null}
          </div>
        ) : isNoMatch ? (
          <div className="gag-state-box" data-sidebar-state="no-match">
            <p>{t('No matching sessions')}</p>
            <button
              type="button"
              className="gag-btn"
              onClick={resetFilters}
              data-clear-filters-btn="true"
            >
              {t('Clear filters')}
            </button>
          </div>
        ) : (
          sections.map((section) => (
            <section
              key={section.key}
              aria-label={t(section.labelKey)}
              data-sidebar-section={section.key}
            >
              <div
                style={{
                  fontSize: 'var(--gag-text-xs)',
                  color: 'var(--gag-text-3)',
                  padding: '4px 6px',
                  fontWeight: 600,
                }}
              >
                {t(section.labelKey)} ({section.allItems.length})
              </div>
              {section.visibleItems.map((item) => {
                const flatIndex = filtered.findIndex((s) => s.id === item.id);
                const isActive = item.id === activeSessionId;
                const isSelected = selectedIds.has(item.id);
                const isRenaming = renamingId === item.id;
                const isTaxonomyOpen = taxonomyMenuId === item.id;

                return (
                  <div
                    key={item.id}
                    className="gag-sidebar-item"
                    data-session-id={item.id}
                    data-active={isActive ? 'true' : 'false'}
                    data-selected={isSelected ? 'true' : 'false'}
                    tabIndex={0}
                    draggable={canEdit}
                    onDragStart={() => setDraggedId(item.id)}
                    onDragOver={(e) => {
                      if (canEdit) e.preventDefault();
                    }}
                    onDrop={() => {
                      if (!canEdit || !draggedId || draggedId === item.id) {
                        return;
                      }
                      const fromIdx = filtered.findIndex((s) => s.id === draggedId);
                      const toIdx = filtered.findIndex((s) => s.id === item.id);
                      if (fromIdx >= 0 && toIdx >= 0) {
                        const reordered = reorderManualSessions(filtered, fromIdx, toIdx);
                        setQuery((p) => ({ ...p, sort: 'manual' }));
                        onReorderSessions?.(reordered);
                      }
                      setDraggedId(null);
                    }}
                    onPointerDown={(e) => {
                      if (e.buttons === 1 && e.shiftKey) {
                        swipeSelectingRef.current = true;
                      }
                    }}
                    onPointerEnter={() => {
                      if (swipeSelectingRef.current) {
                        setSelectedIds((prev) => new Set([...prev, item.id]));
                      }
                    }}
                    onClick={(e) =>
                      handleSelectRow(item, flatIndex, {
                        shiftKey: e.shiftKey,
                        metaKey: e.metaKey,
                        ctrlKey: e.ctrlKey,
                      })
                    }
                    onKeyDown={(e) => {
                      if (e.key === ' ') {
                        e.preventDefault();
                        setSelectedIds((prev) => {
                          const next = new Set(prev);
                          if (next.has(item.id)) next.delete(item.id);
                          else next.add(item.id);
                          return next;
                        });
                      } else if (e.altKey && e.key === 'ArrowUp') {
                        e.preventDefault();
                        handleManualMove(flatIndex, -1);
                      } else if (e.altKey && e.key === 'ArrowDown') {
                        e.preventDefault();
                        handleManualMove(flatIndex, 1);
                      }
                    }}
                  >
                    <div style={{ flex: '1 1 auto', minWidth: 0 }}>
                      {isRenaming ? (
                        <div onClick={(e) => e.stopPropagation()}>
                          <input
                            className="gag-input"
                            type="text"
                            aria-label={t('Rename session')}
                            aria-invalid={renameError ? 'true' : undefined}
                            value={renameDraft}
                            onChange={(e) => {
                              setRenameDraft(e.target.value);
                              setRenameError(null);
                            }}
                            onKeyDown={(e) => {
                              if (e.nativeEvent.isComposing || e.keyCode === 229) {
                                return;
                              }
                              if (e.key === 'Enter') {
                                e.preventDefault();
                                submitRename(item.id);
                              } else if (e.key === 'Escape') {
                                e.preventDefault();
                                setRenamingId(null);
                                setRenameError(null);
                              }
                            }}
                          />
                          {renameError ? (
                            <div
                              role="alert"
                              data-rename-error="true"
                              style={{
                                color: 'var(--gag-danger)',
                                fontSize: 'var(--gag-text-xs)',
                              }}
                            >
                              {renameError}
                            </div>
                          ) : null}
                        </div>
                      ) : (
                        <div
                          style={{ fontWeight: isActive ? 600 : 400 }}
                          onDoubleClick={(e) => {
                            e.stopPropagation();
                            startRename(item);
                          }}
                        >
                          <HighlightText text={item.title} query={query.q} />
                        </div>
                      )}

                      {/* Full-text search match snippets */}
                      {query.q.trim() && item.matchedSnippets && item.matchedSnippets.length > 0 ? (
                        <div style={{ marginTop: '4px' }} data-search-snippets="true">
                          {item.matchedSnippets.map((snippet) => (
                            <button
                              key={snippet.messageId}
                              type="button"
                              className="gag-btn gag-btn-ghost gag-btn-sm"
                              style={{
                                width: '100%',
                                justifyContent: 'flex-start',
                                textAlign: 'left',
                              }}
                              onClick={(e) => {
                                e.stopPropagation();
                                onSelectMessageAnchor?.(item.id, snippet.messageId);
                              }}
                            >
                              <HighlightText text={snippet.text} query={query.q} />
                            </button>
                          ))}
                        </div>
                      ) : null}

                      {/* Inline tag quick-filter buttons */}
                      {item.tags && item.tags.length > 0 ? (
                        <div
                          style={{
                            display: 'flex',
                            flexWrap: 'wrap',
                            gap: '4px',
                            marginTop: '4px',
                          }}
                        >
                          {item.tags.map((tag) => {
                            const pressed = query.tags.includes(tag);
                            return (
                              <button
                                key={tag}
                                type="button"
                                className="gag-chip"
                                aria-pressed={pressed}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  toggleTag(tag);
                                }}
                              >
                                {tag}
                              </button>
                            );
                          })}
                        </div>
                      ) : null}

                      {/* Taxonomy submenu (role="menuitemradio") */}
                      {isTaxonomyOpen && canEdit ? (
                        <div
                          role="menu"
                          aria-label={t('Change category')}
                          className="gag-card"
                          style={{ marginTop: '6px', padding: '4px' }}
                          onClick={(e) => e.stopPropagation()}
                        >
                          {taxonomyOptions.map((opt) => {
                            const checked = item.type === opt.value;
                            return (
                              <button
                                key={opt.value}
                                type="button"
                                role="menuitemradio"
                                aria-checked={checked}
                                className="gag-btn gag-btn-ghost gag-btn-sm"
                                style={{ justifyContent: 'flex-start' }}
                                onClick={() => {
                                  onChangeTaxonomy?.(item.id, opt.value);
                                  setTaxonomyMenuId(null);
                                }}
                              >
                                {opt.label}
                              </button>
                            );
                          })}
                        </div>
                      ) : null}
                    </div>

                    {/* Row quick controls */}
                    {canEdit ? (
                      <div
                        style={{ display: 'flex', gap: '2px', flexShrink: 0 }}
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          type="button"
                          className="gag-btn gag-btn-ghost gag-btn-sm"
                          aria-label={item.pinned ? t('Unpin') : t('Pin')}
                          aria-pressed={Boolean(item.pinned)}
                          onClick={() => onTogglePin?.(item.id, !item.pinned)}
                        >
                          <IconPin size={12} />
                        </button>
                        <button
                          type="button"
                          className="gag-btn gag-btn-ghost gag-btn-sm"
                          aria-label={item.starred ? t('Unstar') : t('Star')}
                          aria-pressed={Boolean(item.starred)}
                          onClick={() => onToggleStar?.(item.id, !item.starred)}
                        >
                          <IconStar size={12} />
                        </button>
                        {!item.archived ? (
                          <button
                            type="button"
                            className="gag-btn gag-btn-ghost gag-btn-sm"
                            aria-label={t('Archive')}
                            onClick={() => handleQuickArchive([item.id])}
                          >
                            <IconArchive size={12} />
                          </button>
                        ) : null}
                        <button
                          type="button"
                          className="gag-btn gag-btn-ghost gag-btn-sm"
                          aria-label={t('Change category')}
                          onClick={() =>
                            setTaxonomyMenuId((prev) => (prev === item.id ? null : item.id))
                          }
                        >
                          <IconMore size={12} />
                        </button>
                        <button
                          type="button"
                          className="gag-btn gag-btn-ghost gag-btn-sm"
                          aria-label={t('Delete permanently')}
                          onClick={() => setDeleteTargetIds([item.id])}
                        >
                          <IconTrash size={12} />
                        </button>
                      </div>
                    ) : null}
                  </div>
                );
              })}

              {section.hiddenCount > 0 ? (
                <button
                  type="button"
                  className="gag-btn gag-btn-ghost gag-btn-sm"
                  data-expand-section={section.key}
                  onClick={() =>
                    setExpandedGroups((prev) => new Set([...prev, section.key]))
                  }
                >
                  {t('Show more ({{count}})', { count: section.hiddenCount })}
                </button>
              ) : null}
            </section>
          ))
        )}
      </div>

      {/* Resizer handle (220-420px drag + keyboard + double-click reset) */}
      {!narrowDrawer ? (
        <div
          className="gag-sidebar-resizer"
          role="separator"
          aria-orientation="vertical"
          aria-label={t('Resize sidebar')}
          aria-valuemin={SIDEBAR_MIN_WIDTH}
          aria-valuemax={SIDEBAR_MAX_WIDTH}
          aria-valuenow={width}
          tabIndex={0}
          onKeyDown={handleResizerKeyDown}
          onPointerDown={handleResizerPointerDown}
          onDoubleClick={() => setWidth(SIDEBAR_DEFAULT_WIDTH)}
        />
      ) : null}

      {/* 5s Quick-archive Undo Toast */}
      {undoState ? (
        <div className="gag-toast" role="status" aria-live="polite" data-undo-toast="true">
          <span>{t('Session archived')}</span>
          <button type="button" className="gag-btn gag-btn-sm" onClick={handleUndoArchive}>
            {t('Undo')}
          </button>
        </div>
      ) : null}

      {/* AutoArchiveDialog */}
      <AutoArchiveDialog
        open={autoArchiveOpen}
        sessions={sessions}
        nowMs={nowMs}
        escapeChain={escapeChain}
        onClose={() => setAutoArchiveOpen(false)}
        onConfirmArchive={(ids, policy) => onAutoArchive?.(ids, policy)}
      />

      {/* Permanent Delete confirmation modal with deleteShare checkbox */}
      {deleteTargetIds.length > 0 ? (
        <GagPortal>
          <div className="gag-backdrop" data-delete-confirm-dialog="true">
            <div
              className="gag-dialog"
              role="dialog"
              aria-modal="true"
              aria-label={t('Delete confirmation')}
            >
              <div className="gag-card-header">
                <span>{t('Delete confirmation')}</span>
                <button
                  type="button"
                  className="gag-btn gag-btn-ghost gag-btn-icon"
                  aria-label={t('Close')}
                  onClick={() => setDeleteTargetIds([])}
                >
                  <IconClose size={16} />
                </button>
              </div>
              <div className="gag-card-body">
                <p>
                  {t('Delete warning {{count}}', { count: deleteTargetIds.length })}
                </p>
                {targetHasShareLink ? (
                  <label style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <input
                      type="checkbox"
                      name="deleteShare"
                      checked={deleteShare}
                      onChange={(e) => setDeleteShare(e.target.checked)}
                    />
                    <span>{t('Also revoke public share link')}</span>
                  </label>
                ) : null}
                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
                  <button
                    type="button"
                    className="gag-btn"
                    onClick={() => setDeleteTargetIds([])}
                  >
                    {t('Cancel')}
                  </button>
                  <button
                    type="button"
                    className="gag-btn gag-btn-danger"
                    data-confirm-permanent-delete="true"
                    onClick={() => {
                      const shouldRevoke = targetHasShareLink && deleteShare;
                      onDeleteSessions?.(deleteTargetIds, {
                        deleteShare: shouldRevoke,
                      });
                      if (shouldRevoke) {
                        setShareRevokedNotice(true);
                      }
                      setDeleteTargetIds([]);
                      setSelectedIds(new Set());
                    }}
                  >
                    {t('Delete permanently')}
                  </button>
                </div>
              </div>
            </div>
          </div>
        </GagPortal>
      ) : null}
    </aside>
  );

  if (narrowDrawer) {
    if (!drawerOpen) {
      return null;
    }
    return (
      <GagPortal>
        <div
          className="gag-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label={t('Sessions')}
          data-sidebar-mobile-drawer="true"
        >
          <div className="gag-drawer gag-drawer-left">{content}</div>
        </div>
      </GagPortal>
    );
  }

  return content;
}
