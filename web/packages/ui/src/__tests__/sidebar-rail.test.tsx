import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  ApprovalsCenterDrawer,
  ArtifactCardList,
  AttachmentPreviewModal,
  AutoArchiveDialog,
  BUILTIN_RAIL_PANEL_IDS,
  ContextHandoffSlot,
  FeatureRail,
  FloatingCardStack,
  InlineProducedStrip,
  PanelDrawer,
  RunsPanelView,
  SessionSidebar,
  TaskListCard,
  TEXT_PREVIEW_MAX_BYTES,
  clampSidebarWidth,
  computeAutoArchiveDryRun,
  computeFacetParentState,
  computeTranscriptMaxWidth,
  groupSessions,
  normalizeTaskStatus,
  parsePanelDeepLink,
  reorderManualSessions,
  serializePanelDeepLink,
  shouldUseDesktopStack,
  tokenizeHighlight,
  truncateTextToMaxBytes,
  validateSessionTitle,
  type ArtifactItem,
  type SessionListItem,
} from '../index.js';

const NOW_MS = Date.UTC(2026, 11, 25, 12, 0, 0);
const DAY_MS = 24 * 60 * 60 * 1000;

function makeSessions(): SessionListItem[] {
  return [
    {
      id: 's-pin',
      title: 'Pinned Ops',
      updatedAtMs: NOW_MS - 3 * DAY_MS,
      createdAtMs: NOW_MS - 5 * DAY_MS,
      pinned: true,
      starred: true,
      type: 'incident',
      project: 'alpha',
      tags: ['urgent'],
      hasShareLink: true,
    },
    {
      id: 's-today',
      title: 'Today Refactor <script>alert(1)</script>',
      updatedAtMs: NOW_MS - 1000,
      createdAtMs: NOW_MS - 2000,
      type: 'code',
      project: 'alpha',
      tags: ['refactor'],
      matchedSnippets: [{ messageId: 'm-42', text: 'Refactor engine loop safely' }],
    },
    {
      id: 's-yest',
      title: 'Yesterday Review',
      updatedAtMs: NOW_MS - DAY_MS,
      createdAtMs: NOW_MS - DAY_MS,
      type: 'general',
      project: 'beta',
    },
    {
      id: 's-old',
      title: 'Older Investigation',
      updatedAtMs: NOW_MS - 40 * DAY_MS,
      createdAtMs: NOW_MS - 40 * DAY_MS,
      type: 'incident',
      project: 'beta',
    },
    {
      id: 's-arch',
      title: 'Archived Thread',
      updatedAtMs: NOW_MS - 10 * DAY_MS,
      createdAtMs: NOW_MS - 10 * DAY_MS,
      archived: true,
      type: 'general',
    },
  ];
}

describe('FUN-123 SessionSidebar & sidebarQuery', () => {
  it('clamps width to 220-420px, rejects blank rename, and computes indeterminate facets', () => {
    expect(clampSidebarWidth(100)).toBe(220);
    expect(clampSidebarWidth(600)).toBe(420);
    expect(clampSidebarWidth(320)).toBe(320);

    expect(validateSessionTitle('   ').ok).toBe(false);
    expect(validateSessionTitle('  Valid Title  ')).toEqual({
      ok: true,
      title: 'Valid Title',
    });

    expect(computeFacetParentState([], ['a', 'b'])).toBe('unchecked');
    expect(computeFacetParentState(['a'], ['a', 'b'])).toBe('indeterminate');
    expect(computeFacetParentState(['a', 'b'], ['a', 'b'])).toBe('checked');
  });

  it('groups into 5 canonical sections and protects active session beyond top-5 preview', () => {
    const sections = groupSessions(makeSessions(), { nowMs: NOW_MS });
    expect(sections.map((s) => s.key)).toEqual([
      'pinned',
      'today',
      'yesterday',
      'earlier',
      'archived',
    ]);

    // 12 items in one project group, active session at index 9 (10th) must stay visible
    const many: SessionListItem[] = Array.from({ length: 12 }, (_, idx) => ({
      id: `p-${idx}`,
      title: `Project Item ${idx}`,
      updatedAtMs: NOW_MS - idx * 1000,
      createdAtMs: NOW_MS - idx * 1000,
      project: 'core',
    }));
    const grouped = groupSessions(many, {
      nowMs: NOW_MS,
      sort: 'project',
      activeSessionId: 'p-9',
    });
    expect(grouped).toHaveLength(1);
    const visIds = grouped[0]!.visibleItems.map((i) => i.id);
    expect(visIds).toContain('p-9');
    expect(visIds.length).toBe(6); // top 5 + protected active item
    expect(grouped[0]!.hiddenCount).toBe(6);
  });

  it('produces XSS-safe highlight tokens, dry-run archive candidates, and manual reorder', () => {
    const segs = tokenizeHighlight('Refactor <script>alert(1)</script>', 'refactor');
    expect(segs[0]).toEqual({ text: 'Refactor', highlight: true });
    expect(segs[1]?.text).toContain('<script>');

    const dry = computeAutoArchiveDryRun(
      makeSessions(),
      { maxActive: 2, inactiveDays: 30 },
      NOW_MS,
    );
    // Pinned and archived are excluded; s-old exceeds cap & inactiveDays
    expect(dry.candidates.map((c) => c.id)).toEqual(['s-old']);

    const reordered = reorderManualSessions(makeSessions(), 0, 2);
    expect(reordered[2]?.id).toBe('s-pin');
    expect(reordered[2]?.manualOrder).toBe(3);
  });

  it('distinguishes emptyState vs noMatchState, renders safe <mark>, menuitemradio, and deleteShare dialog', () => {
    const emptyHtml = renderToStaticMarkup(<SessionSidebar sessions={[]} />);
    expect(emptyHtml).toContain('data-sidebar-state="empty"');
    expect(emptyHtml).not.toContain('data-clear-filters-btn="true"');

    const noMatchHtml = renderToStaticMarkup(
      <SessionSidebar
        sessions={makeSessions()}
        initialQuery={{ q: 'definitely-no-hit' }}
      />,
    );
    expect(noMatchHtml).toContain('data-sidebar-state="no-match"');
    expect(noMatchHtml).toContain('data-sidebar-controls="true"');
    expect(noMatchHtml).toContain('data-clear-filters-btn="true"');

    const fullHtml = renderToStaticMarkup(
      <SessionSidebar
        sessions={makeSessions()}
        activeSessionId="s-today"
        nowMs={NOW_MS}
        initialQuery={{ q: 'Refactor' }}
        initialTaxonomyMenuId="s-today"
        initialDeleteModalIds={['s-pin']}
      />,
    );
    expect(fullHtml).toContain('<mark class="gag-mark">Refactor</mark>');
    expect(fullHtml).not.toContain('<script>alert(1)</script>');
    expect(fullHtml).toContain('role="menuitemradio"');
    expect(fullHtml).toContain('name="deleteShare"');
    expect(fullHtml).toContain('data-delete-confirm-dialog="true"');

    const hiddenHtml = renderToStaticMarkup(
      <SessionSidebar sessions={makeSessions()} collapseMode="hidden" />,
    );
    expect(hiddenHtml).toContain('inert=""');

    const dialogHtml = renderToStaticMarkup(
      <AutoArchiveDialog
        open
        sessions={makeSessions()}
        nowMs={NOW_MS}
        onClose={() => undefined}
        onConfirmArchive={() => undefined}
      />,
    );
    expect(dialogHtml).toContain('data-auto-archive-dialog="true"');
    expect(dialogHtml).toContain('data-dry-run-trigger="true"');
  });
});

describe('FUN-123 FeatureRail, FloatingCardStack, TaskListCard, ArtifactCards, and Drawers', () => {
  it('enforces >1100px & >600px stack breakpoints, 740/960px transcript widths, and ?panel= deep-links', () => {
    expect(BUILTIN_RAIL_PANEL_IDS).toEqual([
      'tasks',
      'artifacts',
      'subagents',
      'runs',
      'workspace',
      'tree',
      'approvals',
    ]);
    expect(shouldUseDesktopStack(1101, 601)).toBe(true);
    expect(shouldUseDesktopStack(1100, 601)).toBe(false);
    expect(shouldUseDesktopStack(1101, 600)).toBe(false);
    expect(computeTranscriptMaxWidth(true)).toBe(740);
    expect(computeTranscriptMaxWidth(false)).toBe(960);

    const url = serializePanelDeepLink('/ask', ['subagents', 'summary']);
    expect(url).toContain('panel=subagents%2Csummary');
    expect(parsePanelDeepLink(url)).toEqual(['subagents', 'summary']);

    const railHtml = renderToStaticMarkup(
      <FeatureRail
        openPanels={['tasks']}
        quiet
        extraPanels={[{ id: 'summary', label: 'Summary', badgeCount: 2, hasLiveActivity: true }]}
        onTogglePanel={() => undefined}
      />,
    );
    expect(railHtml).toContain('data-quiet="true"');
    expect(railHtml).toContain('data-rail-panel="summary"');
    expect(railHtml).toContain('data-panel-badge="summary"');
    expect(railHtml).toContain('data-panel-live="summary"');

    const stackHtml = renderToStaticMarkup(
      <FloatingCardStack
        panels={[
          {
            id: 'runs',
            title: 'Runs',
            content: (
              <RunsPanelView
                runs={[
                  {
                    runId: 'r1',
                    turnIndex: 1,
                    cacheHitPercent: 72.5,
                    toolCallCount: 4,
                    durationMs: 1800,
                    costDisplay: '$0.012',
                    steers: [{ id: 'st1', summary: 'focus tests', status: 'injected' }],
                  },
                ]}
              />
            ),
          },
        ]}
      />,
    );
    expect(stackHtml).toContain('data-stack-width="328"');
    expect(stackHtml).toContain('72.5%');
    expect(stackHtml).toContain('focus tests');

    const drawerHtml = renderToStaticMarkup(
      <PanelDrawer open panelId="tasks" title="Tasks" onClose={() => undefined}>
        <div>panel body</div>
      </PanelDrawer>,
    );
    expect(drawerHtml).toContain('role="dialog"');
    expect(drawerHtml).toContain('aria-modal="true"');
  });

  it('normalizes 5 task states and renders ARIA progressbar, steer banner, and multi-turn switcher', () => {
    expect(normalizeTaskStatus('done')).toBe('completed');
    expect(normalizeTaskStatus('running')).toBe('in_progress');
    expect(normalizeTaskStatus('error')).toBe('failed');
    expect(normalizeTaskStatus('cancelled')).toBe('skipped');
    expect(normalizeTaskStatus('queued')).toBe('pending');

    const html = renderToStaticMarkup(
      <TaskListCard
        taskTurns={[
          [{ id: 't1', title: 'Step 1', status: 'completed' }],
          [
            { id: 't1', title: 'Step 1', status: 'completed' },
            { id: 't2', title: 'Step 2', status: 'in_progress' },
          ],
        ]}
        initialTurnIndex={0}
        activeSteers={[{ phase: 'queued', summary: 'prioritize unit tests' }]}
      />,
    );
    expect(html).toContain('role="progressbar"');
    expect(html).toContain('aria-valuenow="1"');
    expect(html).toContain('data-steer-banner="true"');
    expect(html).toContain('data-back-to-latest-bar="true"');
    expect(html).toContain('1/2');
  });

  it('renders 4 artifact buckets, blocks dangerous URLs, truncates 256KB text to 128KB, and sandboxes PDF', () => {
    const items: ArtifactItem[] = [
      {
        id: 'a1',
        cardKind: 'resource',
        title: 'Cluster Service',
        entityType: 'Service',
        resourceId: 'svc-42',
        status: 'running',
        relevanceScore: 92,
      },
      {
        id: 'a2',
        cardKind: 'file',
        title: 'build.log',
        mimeType: 'text/plain',
        sizeBytes: 256 * 1024,
        relevanceScore: 65,
      },
      {
        id: 'a3',
        cardKind: 'command',
        title: 'Run tests',
        commandText: 'npm test',
        bucket: 'docs',
        evaluating: true,
      },
      {
        id: 'a4',
        cardKind: 'link',
        title: 'Evil Link',
        url: 'javascript:alert(1)',
        domain: 'bad.example',
        reachable: false,
        relevanceScore: 20,
      },
    ];

    const listHtml = renderToStaticMarkup(
      <ArtifactCardList items={items} docsPlugin={{ label: 'Knowledge Docs' }} />,
    );
    expect(listHtml).toContain('Knowledge Docs');
    expect(listHtml).toContain('data-blocked-unsafe-url="true"');
    expect(listHtml).not.toContain('href="javascript:alert(1)"');
    expect(listHtml).toContain('data-link-reachability="unreachable"');
    expect(listHtml).toContain('data-relevance-tier="evaluating"');

    const stripHtml = renderToStaticMarkup(<InlineProducedStrip items={items} />);
    expect(stripHtml).toContain('data-inline-produced-strip="true"');

    const bigText = 'A'.repeat(256 * 1024);
    const trunc = truncateTextToMaxBytes(bigText, TEXT_PREVIEW_MAX_BYTES);
    expect(trunc.truncated).toBe(true);
    expect(trunc.text.length).toBe(TEXT_PREVIEW_MAX_BYTES);

    const textModalHtml = renderToStaticMarkup(
      <AttachmentPreviewModal
        open
        items={[{ id: 'f1', cardKind: 'file', title: 'huge.log', textContent: bigText }]}
        activeIndex={0}
        onClose={() => undefined}
      />,
    );
    expect(textModalHtml).toContain('data-truncated="true"');

    const pdfModalHtml = renderToStaticMarkup(
      <AttachmentPreviewModal
        open
        items={[
          {
            id: 'p1',
            cardKind: 'file',
            title: 'report.pdf',
            mimeType: 'application/pdf',
            pdfUrl: 'https://docs.example.com/report.pdf',
          },
        ]}
        activeIndex={0}
        onClose={() => undefined}
      />,
    );
    expect(pdfModalHtml).toContain('<iframe');
    expect(pdfModalHtml).toContain('sandbox=""');
    expect(pdfModalHtml).not.toContain('allow-scripts');
    expect(pdfModalHtml).not.toContain('allow-same-origin');

    const approvalsHtml = renderToStaticMarkup(
      <ApprovalsCenterDrawer
        open
        entries={[
          {
            sessionId: 's1',
            sessionTitle: 'Ops Session',
            request: { request_id: 'ap1', reason: 'Delete temp disk', risk_level: 'high' },
          },
        ]}
        onClose={() => undefined}
      />,
    );
    expect(approvalsHtml).toContain('data-approvals-center-drawer="true"');

    const handoffHtml = renderToStaticMarkup(
      <ContextHandoffSlot
        chips={[{ id: 'c1', kind: 'Service', label: 'billing-api' }]}
        activeChipId="c1"
        onConvertToTicket={() => undefined}
      />,
    );
    expect(handoffHtml).toContain('data-convert-to-ticket="true"');
  });
});
