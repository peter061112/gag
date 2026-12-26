export const SIDEBAR_MIN_WIDTH = 220;
export const SIDEBAR_MAX_WIDTH = 420;
export const SIDEBAR_DEFAULT_WIDTH = 280;
export const SIDEBAR_KEYBOARD_STEP = 16;

export type SidebarSortMode =
  | 'recent'
  | 'oldest'
  | 'manual'
  | 'type'
  | 'intent'
  | 'project';

export type SidebarSectionKey =
  | 'pinned'
  | 'today'
  | 'yesterday'
  | 'earlier'
  | 'archived';

export interface SessionSnippetMatch {
  messageId: string;
  text: string;
}

export interface SessionListItem {
  id: string;
  title: string;
  titleMode?: 'auto' | 'manual';
  updatedAtMs: number;
  createdAtMs: number;
  pinned?: boolean;
  starred?: boolean;
  archived?: boolean;
  manualOrder?: number;
  type?: string;
  intent?: string;
  project?: string;
  visibility?: 'public' | 'private';
  tags?: readonly string[];
  hasShareLink?: boolean;
  matchedSnippets?: readonly SessionSnippetMatch[];
  facets?: Readonly<Record<string, string | readonly string[]>>;
}

export interface SidebarFacetOption {
  value: string;
  label: string;
  children?: readonly SidebarFacetOption[];
}

export interface SidebarFacetConfig {
  id: string;
  label: string;
  options: readonly SidebarFacetOption[];
}

export interface SidebarQueryState {
  q: string;
  sort: SidebarSortMode;
  starredOnly: boolean;
  tags: readonly string[];
  facets: Readonly<Record<string, readonly string[]>>;
}

export interface HighlightSegment {
  text: string;
  highlight: boolean;
}

export function clampSidebarWidth(width: number): number {
  if (!Number.isFinite(width)) {
    return SIDEBAR_DEFAULT_WIDTH;
  }
  return Math.max(SIDEBAR_MIN_WIDTH, Math.min(SIDEBAR_MAX_WIDTH, Math.round(width)));
}

/**
 * Pure XSS-safe highlight tokenizer returning plain text segments so React
 * renders `<mark>` nodes strictly as safe React elements (no raw HTML injection).
 */
export function tokenizeHighlight(text: string, query: string): HighlightSegment[] {
  const needle = query.trim();
  if (!needle) {
    return [{ text, highlight: false }];
  }
  const lowerText = text.toLowerCase();
  const lowerNeedle = needle.toLowerCase();
  const segments: HighlightSegment[] = [];
  let cursor = 0;

  while (cursor < text.length) {
    const idx = lowerText.indexOf(lowerNeedle, cursor);
    if (idx < 0) {
      segments.push({ text: text.slice(cursor), highlight: false });
      break;
    }
    if (idx > cursor) {
      segments.push({ text: text.slice(cursor, idx), highlight: false });
    }
    segments.push({
      text: text.slice(idx, idx + needle.length),
      highlight: true,
    });
    cursor = idx + needle.length;
  }

  return segments.length > 0 ? segments : [{ text, highlight: false }];
}

export type TitleValidationResult =
  | { ok: true; title: string }
  | { ok: false; error: 'blank' };

export function validateSessionTitle(raw: string): TitleValidationResult {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return { ok: false, error: 'blank' };
  }
  return { ok: true, title: trimmed };
}

export type FacetCheckState = 'checked' | 'unchecked' | 'indeterminate';

export function computeFacetParentState(
  selectedValues: readonly string[],
  childValues: readonly string[],
): FacetCheckState {
  if (childValues.length === 0) {
    return 'unchecked';
  }
  const selectedSet = new Set(selectedValues);
  let matched = 0;
  for (const val of childValues) {
    if (selectedSet.has(val)) {
      matched += 1;
    }
  }
  if (matched === 0) {
    return 'unchecked';
  }
  if (matched === childValues.length) {
    return 'checked';
  }
  return 'indeterminate';
}

function getSessionFacetValues(item: SessionListItem, facetId: string): string[] {
  if (facetId === 'type' && item.type) return [item.type];
  if (facetId === 'intent' && item.intent) return [item.intent];
  if (facetId === 'project' && item.project) return [item.project];
  if (facetId === 'visibility' && item.visibility) return [item.visibility];
  if (facetId === 'archive') return [item.archived ? 'archived' : 'active'];
  const custom = item.facets?.[facetId];
  if (typeof custom === 'string') return [custom];
  if (Array.isArray(custom)) return [...custom];
  return [];
}

export function countFacetHits(
  sessions: readonly SessionListItem[],
  facetId: string,
  value: string,
): number {
  let count = 0;
  for (const item of sessions) {
    if (getSessionFacetValues(item, facetId).includes(value)) {
      count += 1;
    }
  }
  return count;
}

export function filterAndSortSessions(
  sessions: readonly SessionListItem[],
  query: SidebarQueryState,
): SessionListItem[] {
  const needle = query.q.trim().toLowerCase();

  const filtered = sessions.filter((item) => {
    if (query.starredOnly && !item.starred) {
      return false;
    }
    if (query.tags.length > 0) {
      const itemTags = new Set(item.tags ?? []);
      for (const tag of query.tags) {
        if (!itemTags.has(tag)) {
          return false;
        }
      }
    }
    for (const [facetId, selected] of Object.entries(query.facets)) {
      if (!selected || selected.length === 0) {
        continue;
      }
      const itemVals = getSessionFacetValues(item, facetId);
      if (!selected.some((v) => itemVals.includes(v))) {
        return false;
      }
    }
    if (needle.length > 0) {
      const inTitle = item.title.toLowerCase().includes(needle);
      const inTags = (item.tags ?? []).some((t) => t.toLowerCase().includes(needle));
      const inSnippets = (item.matchedSnippets ?? []).some((s) =>
        s.text.toLowerCase().includes(needle),
      );
      if (!inTitle && !inTags && !inSnippets) {
        return false;
      }
    }
    return true;
  });

  const sorted = [...filtered];
  sorted.sort((a, b) => {
    switch (query.sort) {
      case 'oldest':
        return a.createdAtMs - b.createdAtMs;
      case 'manual':
        return (a.manualOrder ?? Number.MAX_SAFE_INTEGER) - (b.manualOrder ?? Number.MAX_SAFE_INTEGER);
      case 'type':
        return (a.type ?? '').localeCompare(b.type ?? '') || b.updatedAtMs - a.updatedAtMs;
      case 'intent':
        return (a.intent ?? '').localeCompare(b.intent ?? '') || b.updatedAtMs - a.updatedAtMs;
      case 'project':
        return (a.project ?? '').localeCompare(b.project ?? '') || b.updatedAtMs - a.updatedAtMs;
      case 'recent':
      default:
        return b.updatedAtMs - a.updatedAtMs;
    }
  });

  return sorted;
}

export interface SessionSectionGroup {
  key: string;
  labelKey: string;
  allItems: SessionListItem[];
  visibleItems: SessionListItem[];
  hiddenCount: number;
}

function applyTopNWithActiveProtection(
  items: SessionListItem[],
  topN: number,
  expanded: boolean,
  activeSessionId?: string | null,
): { visibleItems: SessionListItem[]; hiddenCount: number } {
  if (expanded || items.length <= topN) {
    return { visibleItems: items, hiddenCount: 0 };
  }
  const head = items.slice(0, topN);
  const headIds = new Set(head.map((item) => item.id));
  if (activeSessionId && !headIds.has(activeSessionId)) {
    const activeItem = items.find((item) => item.id === activeSessionId);
    if (activeItem) {
      const visibleItems = [...head, activeItem];
      return {
        visibleItems,
        hiddenCount: Math.max(0, items.length - visibleItems.length),
      };
    }
  }
  return {
    visibleItems: head,
    hiddenCount: items.length - head.length,
  };
}

const MS_PER_DAY = 24 * 60 * 60 * 1000;

function startOfDayMs(ts: number): number {
  const d = new Date(ts);
  d.setHours(0, 0, 0, 0);
  return d.getTime();
}

export interface GroupSessionsOptions {
  nowMs?: number;
  activeSessionId?: string | null;
  expandedGroups?: ReadonlySet<string>;
  topN?: number;
  sort?: SidebarSortMode;
}

/**
 * Groups sessions into the canonical 5 sections (`pinned`, `today`, `yesterday`,
 * `earlier`, `archived`) or by taxonomy field (`type` / `intent` / `project`),
 * preserving top-5 preview while guaranteeing the active session is never hidden.
 */
export function groupSessions(
  sessions: readonly SessionListItem[],
  options: GroupSessionsOptions = {},
): SessionSectionGroup[] {
  const nowMs = options.nowMs ?? Date.now();
  const topN = options.topN ?? 5;
  const expandedGroups = options.expandedGroups ?? new Set<string>();
  const sort = options.sort ?? 'recent';

  if (sort === 'type' || sort === 'intent' || sort === 'project') {
    const buckets = new Map<string, SessionListItem[]>();
    for (const item of sessions) {
      const rawKey =
        sort === 'type'
          ? item.type
          : sort === 'intent'
            ? item.intent
            : item.project;
      const groupKey = rawKey && rawKey.trim().length > 0 ? rawKey : 'uncategorized';
      const arr = buckets.get(groupKey) ?? [];
      arr.push(item);
      buckets.set(groupKey, arr);
    }
    const groups: SessionSectionGroup[] = [];
    for (const [key, list] of buckets) {
      const { visibleItems, hiddenCount } = applyTopNWithActiveProtection(
        list,
        topN,
        expandedGroups.has(key),
        options.activeSessionId,
      );
      groups.push({
        key,
        labelKey: key,
        allItems: list,
        visibleItems,
        hiddenCount,
      });
    }
    return groups;
  }

  const todayStart = startOfDayMs(nowMs);
  const yesterdayStart = todayStart - MS_PER_DAY;

  const buckets: Record<SidebarSectionKey, SessionListItem[]> = {
    pinned: [],
    today: [],
    yesterday: [],
    earlier: [],
    archived: [],
  };

  for (const item of sessions) {
    if (item.archived) {
      buckets.archived.push(item);
    } else if (item.pinned) {
      buckets.pinned.push(item);
    } else if (item.updatedAtMs >= todayStart) {
      buckets.today.push(item);
    } else if (item.updatedAtMs >= yesterdayStart) {
      buckets.yesterday.push(item);
    } else {
      buckets.earlier.push(item);
    }
  }

  const labels: Record<SidebarSectionKey, string> = {
    pinned: 'Pinned',
    today: 'Today',
    yesterday: 'Yesterday',
    earlier: 'Earlier',
    archived: 'Archived',
  };

  const order: SidebarSectionKey[] = [
    'pinned',
    'today',
    'yesterday',
    'earlier',
    'archived',
  ];

  const result: SessionSectionGroup[] = [];
  for (const key of order) {
    const allItems = buckets[key];
    if (allItems.length === 0) {
      continue;
    }
    const { visibleItems, hiddenCount } = applyTopNWithActiveProtection(
      allItems,
      topN,
      expandedGroups.has(key),
      options.activeSessionId,
    );
    result.push({
      key,
      labelKey: labels[key],
      allItems,
      visibleItems,
      hiddenCount,
    });
  }

  return result;
}

export interface AutoArchivePolicy {
  maxActive: number;
  inactiveDays: number;
}

export interface AutoArchiveDryRunResult {
  candidates: SessionListItem[];
  count: number;
}

/**
 * Pure read-only Dry-Run calculator for `<AutoArchiveDialog>` (FUN-123 §2.3.5).
 * Pinned and already-archived sessions are never targeted.
 */
export function computeAutoArchiveDryRun(
  sessions: readonly SessionListItem[],
  policy: AutoArchivePolicy,
  nowMs = Date.now(),
): AutoArchiveDryRunResult {
  const active = sessions
    .filter((item) => !item.archived && !item.pinned)
    .sort((a, b) => b.updatedAtMs - a.updatedAtMs);

  const cutoffMs = nowMs - Math.max(0, policy.inactiveDays) * MS_PER_DAY;
  const maxActive = Math.max(0, policy.maxActive);
  const candidateIds = new Set<string>();
  const candidates: SessionListItem[] = [];

  active.forEach((item, index) => {
    const exceedsCap = index >= maxActive;
    const exceedsAge = policy.inactiveDays > 0 && item.updatedAtMs < cutoffMs;
    if ((exceedsCap || exceedsAge) && !candidateIds.has(item.id)) {
      candidateIds.add(item.id);
      candidates.push(item);
    }
  });

  return { candidates, count: candidates.length };
}

export function reorderManualSessions(
  sessions: readonly SessionListItem[],
  fromIndex: number,
  toIndex: number,
): SessionListItem[] {
  if (
    fromIndex < 0 ||
    toIndex < 0 ||
    fromIndex >= sessions.length ||
    toIndex >= sessions.length ||
    fromIndex === toIndex
  ) {
    return [...sessions];
  }
  const next = [...sessions];
  const [moved] = next.splice(fromIndex, 1);
  if (!moved) {
    return [...sessions];
  }
  next.splice(toIndex, 0, moved);
  return next.map((item, idx) => ({
    ...item,
    manualOrder: idx + 1,
  }));
}
