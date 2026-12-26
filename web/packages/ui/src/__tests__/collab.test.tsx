import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { createBranchDraftStore } from '@gag/ui-core';
import {
  ArchiveLockBanner,
  BranchNavigator,
  ExportSessionDialog,
  MessageActionBar,
  MessageFeedbackControl,
  OtherTabStreamingBanner,
  ReadOnlyPermissionBanner,
  ReadOnlyShareBanner,
  SessionDeepLinkError,
  SessionTreePanel,
  ShareSessionDialog,
  computeDagLayout,
  exportConversationJSON,
  exportConversationMarkdown,
  getSiblingBranchInfo,
  projectActiveBranch,
  transitionShareState,
  type DagEntryNode,
  type DeepLinkErrorKind,
} from '../index.js';

function makeDagNodes(): DagEntryNode[] {
  return [
    { id: 'u1', parentId: null, role: 'user', content: 'Initial question' },
    {
      id: 'a1',
      parentId: 'u1',
      role: 'assistant',
      content: 'Branch 1 answer',
      thinking: 'reasoning 1',
      toolSteps: [{ tool_name: 'read_file', args_summary: 'main.go', status: 'completed' }],
    },
    { id: 'a2', parentId: 'u1', role: 'assistant', content: 'Branch 2 answer' },
    { id: 'a3', parentId: 'u1', role: 'assistant', content: 'Branch 3 answer' },
    {
      id: 'cmp1',
      parentId: 'a2',
      role: 'compaction',
      surfaceOp: 'replace',
      tokensBefore: 120_000,
      tokensAfter: 24_000,
      content: 'Compacted summary',
    },
    {
      id: 'bs1',
      parentId: 'cmp1',
      role: 'branch_summary',
      content: 'Carried conclusion from sibling branch',
    },
  ];
}

describe('FUN-148 DAG branching, lossless 128KB export, share/archive/read-only locks, 4-tier errors, and feedback', () => {
  it('computes active branch projection, sibling navigator (< 1 / 3 >), and DAG topology markers', () => {
    const nodes = makeDagNodes();
    const projected = projectActiveBranch(nodes, 'bs1');
    expect(projected.map((n) => n.id)).toEqual(['u1', 'a2', 'cmp1', 'bs1']);

    const sib = getSiblingBranchInfo(nodes, 'a1');
    expect(sib.index).toBe(0);
    expect(sib.total).toBe(3);
    expect(sib.prevId).toBeNull();
    expect(sib.nextId).toBe('a2');

    const layout = computeDagLayout(nodes, 'bs1');
    expect(layout.find((r) => r.node.id === 'bs1')?.isHead).toBe(true);
    expect(layout.find((r) => r.node.id === 'cmp1')?.isCompactionReplace).toBe(true);
    expect(layout.find((r) => r.node.id === 'bs1')?.isBranchSummary).toBe(true);

    const navHtml = renderToStaticMarkup(
      <BranchNavigator
        currentIndex={sib.index}
        total={sib.total}
        prevId={sib.prevId}
        nextId={sib.nextId}
        onSelectBranch={() => undefined}
      />,
    );
    expect(navHtml).toContain('1 / 3');
    expect(navHtml).toContain('data-branch-prev="true"');

    const treeHtml = renderToStaticMarkup(
      <SessionTreePanel
        nodes={nodes}
        headId="bs1"
        canEdit={false}
        onSwitchBranch={() => undefined}
        onForkFromNode={() => undefined}
      />,
    );
    expect(treeHtml).toContain('data-head-badge="true"');
    expect(treeHtml).toContain('data-compaction-replace-badge="true"');
    expect(treeHtml).toContain('data-branch-summary-badge="true"');
    expect(treeHtml).toContain('disabled=""');
  });

  it('exports >64KB (128KB) messages 100% losslessly in both .md and .json DAG formats', () => {
    const huge128KB = 'M'.repeat(128 * 1024);
    const nodes: DagEntryNode[] = [
      { id: 'u1', parentId: null, role: 'user', content: 'Generate large report' },
      {
        id: 'a1',
        parentId: 'u1',
        role: 'assistant',
        content: huge128KB,
        thinking: 'internal thoughts',
        toolSteps: [{ tool_name: 'gen', args_summary: 'report', status: 'completed' }],
      },
    ];

    const mdWithAll = exportConversationMarkdown(
      { sessionId: 's-128k', title: 'Big Session' },
      nodes,
      'a1',
      { includeThinking: true, includeToolSteps: true },
    );
    expect(mdWithAll).toContain(huge128KB);
    expect(mdWithAll).toContain('internal thoughts');
    expect(mdWithAll).toContain('`gen`');

    const mdPlain = exportConversationMarkdown(
      { sessionId: 's-128k', title: 'Big Session' },
      nodes,
      'a1',
      { includeThinking: false, includeToolSteps: false },
    );
    expect(mdPlain).toContain(huge128KB);
    expect(mdPlain).not.toContain('internal thoughts');
    expect(mdPlain).not.toContain('Tool Steps');

    const jsonStr = exportConversationJSON(
      { sessionId: 's-128k', title: 'Big Session' },
      nodes,
      'a1',
    );
    const parsed = JSON.parse(jsonStr) as {
      version: number;
      head_entry_id: string;
      nodes: DagEntryNode[];
    };
    expect(parsed.version).toBe(1);
    expect(parsed.head_entry_id).toBe('a1');
    expect(parsed.nodes[1]?.content.length).toBe(128 * 1024);
    expect(parsed.nodes[1]?.content).toBe(huge128KB);
  });

  it('renders all 4 SessionDeepLinkError states with role="alert" and tabIndex="-1"', () => {
    const kinds: DeepLinkErrorKind[] = [
      'conv-missing',
      'conv-failed',
      'share-missing',
      'share-failed',
    ];
    for (const kind of kinds) {
      const html = renderToStaticMarkup(
        <SessionDeepLinkError
          kind={kind}
          detail="internal-db-detail"
          onRetry={() => undefined}
          onBackToList={() => undefined}
          onNewSession={() => undefined}
        />,
      );
      expect(html).toContain(`data-deeplink-error="${kind}"`);
      expect(html).toContain('role="alert"');
      expect(html).toContain('tabindex="-1"');
      if (kind === 'share-missing') {
        expect(html).not.toContain('internal-db-detail');
      }
    }
  });

  it('enforces idempotent share revocation, lock banners, feedback, tailActions, and branch draft isolation', () => {
    expect(transitionShareState('shared', 'revoke_start')).toBe('revoking');
    expect(transitionShareState('revoking', 'revoke_ok')).toBe('revoked');
    expect(transitionShareState('revoked', 'revoke_start')).toBe('revoked');
    expect(transitionShareState('revoked', 'revoke_ok')).toBe('revoked');

    const shareHtml = renderToStaticMarkup(
      <>
        <ReadOnlyShareBanner title="Shared Snapshot" snapshotTime="2026-12-25" onForkSnapshot={() => undefined} />
        <ShareSessionDialog
          open
          initialState="shared"
          initialShareUrl="https://app.example.com/s/123?token=abc"
          onCreateShare={() => 'https://app.example.com/s/123'}
          onRevokeShare={() => undefined}
          onClose={() => undefined}
        />
        <ArchiveLockBanner canEdit onRestore={() => undefined} />
        <ReadOnlyPermissionBanner />
        <OtherTabStreamingBanner />
        <ExportSessionDialog
          open
          meta={{ sessionId: 's1', title: 'Demo' }}
          nodes={makeDagNodes()}
          headId="bs1"
          onClose={() => undefined}
        />
      </>,
    );
    expect(shareHtml).toContain('data-readonly-share-banner="true"');
    expect(shareHtml).not.toContain('token=abc');
    expect(shareHtml).toContain('data-archive-lock-banner="true"');
    expect(shareHtml).toContain('data-readonly-permission-banner="true"');
    expect(shareHtml).toContain('data-other-tab-streaming="true"');
    expect(shareHtml).toContain('data-export-session-dialog="true"');

    const feedbackHtml = renderToStaticMarkup(
      <MessageFeedbackControl
        messageId="m1"
        initialRating="helpful"
        onSubmitFeedback={() => undefined}
      />,
    );
    expect(feedbackHtml).toContain('aria-pressed="true"');

    const actionHtml = renderToStaticMarkup(
      <MessageActionBar
        messageId="m1"
        role="assistant"
        content="answer"
        canEdit={false}
        onRegenerateBranch={() => undefined}
        onSubmitFeedback={() => undefined}
        tailActions={[
          {
            id: 'save-kb',
            label: '沉淀到知识库',
            requiresEdit: true,
            onAction: () => undefined,
          },
          {
            id: 'export-ref',
            label: '导出引用',
            requiresEdit: false,
            onAction: () => undefined,
          },
        ]}
      />,
    );
    expect(actionHtml).toContain('沉淀到知识库');
    expect(actionHtml).toContain('导出引用');
    expect(actionHtml).toContain('data-can-edit="false"');

    // Branch draft isolation keyed by (session_id, branch_head_id)
    const drafts = createBranchDraftStore();
    drafts.set('sess-1', 'branch-a', 'draft for A');
    drafts.set('sess-1', 'branch-b', 'draft for B');
    expect(drafts.get('sess-1', 'branch-a')).toBe('draft for A');
    expect(drafts.get('sess-1', 'branch-b')).toBe('draft for B');
  });
});
