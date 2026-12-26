import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import type { UsageUpdatePayload } from '@gag/ui-core';
import {
  AgentComposer,
  ApprovalPromptCard,
  ClarificationWizardCard,
  EffortSelector,
  InlineFollowupCard,
  MarkdownRenderer,
  McpConnectDialog,
  SkillPicker,
  SubagentTraceTree,
  TemplateAssistCard,
  ThinkingBlock,
  ToolActivityBar,
  UsageRing,
  clampHeadingLevel,
  computeRemainingTtlSeconds,
  createStopResendGuard,
  detectMagicMime,
  parseInlineNodes,
  renderPromptTemplate,
  spliceVoiceTranscriptAtCursor,
  trimAutolink,
  validateAttachmentBatch,
} from '../index.js';

function makeUsage(used: number, limit = 384_000): UsageUpdatePayload {
  const sys = Math.floor(used * 0.1);
  const tools = Math.floor(used * 0.15);
  const hist = Math.floor(used * 0.45);
  const out = Math.floor(used * 0.2);
  const active = used - sys - tools - hist - out;
  return {
    context_breakdown: {
      system_prompt_tokens: sys,
      tools_schema_tokens: tools,
      history_tokens: hist,
      tool_outputs_tokens: out,
      active_turn_tokens: active,
    },
    used,
    limit,
    headroom_tokens: Math.max(0, limit - used),
    physical_limit: 1_000_000,
    compact_threshold: Math.round(limit * 0.85),
    cache_read_tokens: 12_000,
    cache_write_tokens: 2_000,
    cache_hit_ratio: 0.65,
    cache_known: true,
    cost_usd: 0.0425,
    cost_known: true,
    estimated: false,
    currency: 'USD',
    model: 'model-v1',
    duration_ms: 1420,
    partial_history: false,
  };
}

describe('FUN-124 Composer, Magic Bytes, Stop-Resend Guard, Effort, MCP, SkillPicker & UsageRing', () => {
  it('enforces client-side Magic Bytes validation and configurable attachment caps', () => {
    const pngHeader = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const pdfHeader = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37]);
    const fakePngText = new TextEncoder().encode('plain text pretending to be png');

    expect(detectMagicMime(pngHeader)).toBe('image/png');
    expect(detectMagicMime(pdfHeader)).toBe('application/pdf');
    expect(detectMagicMime(fakePngText)).toBe('text/plain');

    const spoofResult = validateAttachmentBatch([
      {
        name: 'spoof.png',
        claimedMime: 'image/png',
        sizeBytes: fakePngText.length,
        headerBytes: fakePngText,
      },
    ]);
    expect(spoofResult.accepted).toHaveLength(0);
    expect(spoofResult.rejections[0]?.code).toBe('magic_bytes_mismatch');

    // Host override: maxFiles=4, maxTotalBytes=6 MiB
    const validFive = Array.from({ length: 5 }, (_, i) => ({
      name: `img-${i}.png`,
      sizeBytes: 1024,
      headerBytes: pngHeader,
    }));
    const hostCapResult = validateAttachmentBatch(validFive, [], {
      maxFiles: 4,
      maxTotalBytes: 6 * 1024 * 1024,
    });
    expect(hostCapResult.accepted).toHaveLength(4);
    expect(hostCapResult.rejections[0]?.code).toBe('max_files_exceeded');
  });

  it('splices 3-mode voice transcript at cursor and guards Stop-then-Resend within 1500ms', async () => {
    const spliced = spliceVoiceTranscriptAtCursor('Hello world', 6, 6, 'new ');
    expect(spliced).toEqual({ nextDraft: 'Hello new world', nextCursor: 10 });

    const fastGuard = createStopResendGuard(500);
    fastGuard.beginStop(new Promise((r) => setTimeout(r, 15)));
    expect(fastGuard.isStopPending()).toBe(true);
    const settled = await fastGuard.awaitStopBeforeResend();
    expect(settled).toBe('settled');

    const slowGuard = createStopResendGuard(20);
    slowGuard.beginStop(new Promise((r) => setTimeout(r, 200)));
    const timedOut = await slowGuard.awaitStopBeforeResend();
    expect(timedOut).toBe('timed_out');
  });

  it('renders UsageRing 22x22 SVG, 85% warning switch, 5-segment breakdown, partial disclaimer, and /compact dialog', () => {
    const okUsage = makeUsage(161_280); // 42%
    const okHtml = renderToStaticMarkup(<UsageRing usage={okUsage} initialOpen />);
    expect(okHtml).toContain('width="22"');
    expect(okHtml).toContain('height="22"');
    expect(okHtml).toContain('r="9"');
    expect(okHtml).toContain('pathLength="100"');
    expect(okHtml).toContain('data-usage-warning="false"');
    expect(okHtml).toContain('data-ring-stroke="var(--gag-ai-accent-hover)"');
    expect(okHtml).toContain('data-breakdown-segment="system_prompt_tokens"');
    expect(okHtml).toContain('data-breakdown-segment="active_turn_tokens"');
    expect(okHtml).toContain('data-cache-hit-row="true"');
    expect(okHtml).toContain('65.0%');

    const warnUsage = { ...makeUsage(337_920), partial_history: true }; // 88% >= 85%
    const warnHtml = renderToStaticMarkup(
      <UsageRing
        usage={warnUsage}
        initialOpen
        initialCompactDialogOpen
        compaction={{ phase: 'done', count: 2, lastSavedTokens: 45_000 }}
        onTriggerCompact={() => undefined}
      />,
    );
    expect(warnHtml).toContain('data-usage-warning="true"');
    expect(warnHtml).toContain('data-ring-stroke="var(--gag-warning)"');
    expect(warnHtml).toContain('data-partial-history-disclaimer="true"');
    expect(warnHtml).toContain('data-compact-confirm-dialog="true"');
    expect(warnHtml).toContain('45000');
  });

  it('renders 4-state AgentComposer (codeSync default OFF), EffortSelector, SkillPicker, and McpConnectDialog', () => {
    const collapsedHtml = renderToStaticMarkup(
      <AgentComposer
        mode="collapsed"
        isStreaming
        usage={makeUsage(50_000)}
        onSend={() => undefined}
        onStop={() => undefined}
      />,
    );
    expect(collapsedHtml).toContain('data-composer-mode="collapsed"');
    expect(collapsedHtml).toContain('data-usage-ring="true"');

    const steerHtml = renderToStaticMarkup(
      <AgentComposer
        mode="live-steer"
        isStreaming
        awaitingFirstToken
        ttftEtaSeconds={2}
        onSend={() => undefined}
        onStop={() => undefined}
      />,
    );
    expect(steerHtml).toContain('data-composer-mode="live-steer"');
    expect(steerHtml).toContain('data-ttft-eta="true"');

    const expandedHtml = renderToStaticMarkup(
      <AgentComposer
        mode="expanded"
        enableCodeSyncToggle
        effort={{ effort: 'xhigh', ultraConcurrent: true }}
        onEffortChange={() => undefined}
        skillCatalog={[{ id: 'sk1', name: 'SQL Helper' }]}
        selectedSkillIds={['sk1']}
        onSelectedSkillIdsChange={() => undefined}
        onSend={() => undefined}
      />,
    );
    expect(expandedHtml).toContain('data-code-sync-toggle="true"');
    expect(expandedHtml).toContain('aria-pressed="false"'); // codeSync strictly OFF by default
    expect(expandedHtml).toContain('data-effort-level="xhigh"');
    expect(expandedHtml).toContain('data-ultra-concurrent="true"');
    expect(expandedHtml).toContain('data-selected-skill="sk1"');
    // IG-3 BUG #4: <label> must not carry prohibited aria-label; use .gag-sr-only + aria-label on <input type="file">
    expect(expandedHtml).not.toMatch(/<label\b[^>]*\baria-label=/);
    expect(expandedHtml).toContain('<span class="gag-sr-only">');
    expect(expandedHtml).toMatch(/<input\b[^>]*type="file"[^>]*aria-label=/);

    const effortHtml = renderToStaticMarkup(
      <EffortSelector
        value={{ effort: 'high', ultraConcurrent: true }}
        onChange={() => undefined}
      />,
    );
    expect(effortHtml).toContain('data-recommended-subagents="8"');

    const pickerHtml = renderToStaticMarkup(
      <SkillPicker
        catalog={[{ id: 'a', name: 'Audit' }]}
        selectedIds={['a']}
        initialOpen
        onChange={() => undefined}
      />,
    );
    expect(pickerHtml).toContain('data-skill-picker-popover="true"');

    const mcpHtml = renderToStaticMarkup(
      <McpConnectDialog
        open
        servers={[{ id: 'm1', name: 'fs-mcp', status: 'online', toolCount: 5 }]}
        clientConfigSnippet='{"mcpServers":{}}'
        onRotateKey={() => 'new-val'}
        onRevokeKey={() => undefined}
        onClose={() => undefined}
      />,
    );
    expect(mcpHtml).toContain('data-mcp-connect-dialog="true"');
    expect(mcpHtml).toContain('data-rotate-mcp-key="true"');
    expect(mcpHtml).toContain('data-revoke-mcp-key="true"');
  });
});

describe('FUN-124 MarkdownRenderer, ThinkingBlock, SubagentTraceTree, and Human-in-the-Loop Cards', () => {
  it('handles CJK trimAutolink, h1->h3 clamp, safe HTML <a> normalization, and >64KB fast fallback', () => {
    expect(trimAutolink('https://example.com/docs。')).toEqual({
      url: 'https://example.com/docs',
      trailing: '。',
    });
    expect(clampHeadingLevel(1)).toBe(3);
    expect(clampHeadingLevel(3)).toBe(5);

    const safeInline = parseInlineNodes(
      'Click <a href="https://example.com/a?token=abc" onclick="alert(1)">Link</a> and <a href="javascript:alert(1)">Evil</a>',
    );
    expect(safeInline).toContainEqual({
      type: 'link',
      href: 'https://example.com/a',
      label: 'Link',
    });
    expect(safeInline).toContainEqual({ type: 'text', text: 'Evil' });

    const mdHtml = renderToStaticMarkup(
      <MarkdownRenderer
        content={'# Top Title\n\n见https://example.com/path。\n\n```ts\nconst x = 1;\n```'}
      />,
    );
    expect(mdHtml).toContain('<h3>');
    expect(mdHtml).not.toContain('<h1>');
    expect(mdHtml).toContain('href="https://example.com/path"');
    expect(mdHtml).toContain('class="gag-code-block"');

    const bigMd = 'X'.repeat(96 * 1024);
    const fallbackHtml = renderToStaticMarkup(<MarkdownRenderer content={bigMd} />);
    expect(fallbackHtml).toContain('data-markdown-fast-fallback="true"');
  });

  it('renders ThinkingBlock, ToolActivityBar, nested SubagentTraceTree, ClarificationWizardCard, ApprovalPromptCard, InlineFollowupCard, and TemplateAssistCard', () => {
    const thinkOpenHtml = renderToStaticMarkup(
      <ThinkingBlock thinking="analyzing..." firstContentReceived={false} />,
    );
    expect(thinkOpenHtml).toContain('data-thinking-expanded="true"');

    const thinkClosedHtml = renderToStaticMarkup(
      <ThinkingBlock thinking="analyzing..." firstContentReceived durationMs={1400} />,
    );
    expect(thinkClosedHtml).toContain('data-thinking-expanded="false"');
    expect(thinkClosedHtml).toContain('1.4');

    const toolHtml = renderToStaticMarkup(
      <ToolActivityBar
        step={{ tool_name: 'grep', args_summary: 'pattern=foo', status: 'completed', duration_ms: 210 }}
      />,
    );
    expect(toolHtml).toContain('data-tool-name="grep"');

    const treeHtml = renderToStaticMarkup(
      <SubagentTraceTree
        nodes={[
          {
            subagent_id: 'sa-root',
            name: 'Planner',
            isolation: 'lightweight',
            status: 'running',
            cache_hit_ratio: 0.8,
          },
          {
            subagent_id: 'sa-child',
            parent_agent_id: 'sa-root',
            name: 'Builder',
            isolation: 'isolated',
            isolation_backend: 'dtfs',
            status: 'done',
            scripts: [{ command: 'go test ./...', exitCode: 0 }],
            submitSummary: {
              conclusion: 'All tests pass',
              referencedFiles: ['pkg/engine.go'],
            },
          },
          {
            subagent_id: 'sa-remote',
            parent_agent_id: 'sa-root',
            name: 'Remote Worker',
            isolation: 'remote',
            status: 'done',
          },
        ]}
        onCancelSubagent={() => undefined}
      />,
    );
    expect(treeHtml).toContain('isolated:dtfs');
    expect(treeHtml).toContain('data-isolation-badge="remote"');
    expect(treeHtml).toContain('data-cancel-subagent="sa-root"');
    expect(treeHtml).toContain('pkg/engine.go');

    const wizardHtml = renderToStaticMarkup(
      <ClarificationWizardCard
        request={{
          request_id: 'ask-1',
          questions: [
            {
              id: 'q1',
              prompt: 'Target environment?',
              allow_other: true,
              options: [
                { id: 'o1', label: 'Staging', recommended: true },
                { id: 'o2', label: 'Dev' },
              ],
            },
          ],
        }}
        onSubmit={() => undefined}
      />,
    );
    expect(wizardHtml).toContain('data-clarification-wizard="true"');
    expect(wizardHtml).toContain('推荐');

    expect(computeRemainingTtlSeconds({ ttl_seconds: 30 }, 35_000, 1_000)).toBe(0);
    const expiredApprovalHtml = renderToStaticMarkup(
      <ApprovalPromptCard
        request={{
          request_id: 'ap-1',
          reason: 'Remove stale artifacts',
          risk_level: 'high',
          ttl_seconds: 0,
          items: [{ id: 'i1', action: 'delete', resource: 'bucket/tmp' }],
        }}
        nowMs={10_000}
      />,
    );
    expect(expiredApprovalHtml).toContain('data-approval-expired="true"');
    expect(expiredApprovalHtml).toContain('审批已过期');
    expect(expiredApprovalHtml).toContain('disabled=""');

    const followupHtml = renderToStaticMarkup(
      <InlineFollowupCard
        fields={[{ id: 'env', label: 'Env', options: ['dev', 'test'] }]}
        onSubmit={() => undefined}
      />,
    );
    expect(followupHtml).toContain('data-non-blocking="true"');

    expect(renderPromptTemplate('Check {{svc}} dry={{dry}}', { svc: 'api', dry: true })).toBe(
      'Check api dry=true',
    );
    const tplHtml = renderToStaticMarkup(
      <TemplateAssistCard
        promptTemplate="Deploy {{svc}}"
        fields={[{ id: 'svc', label: 'Service', kind: 'text', required: true, defaultValue: 'web' }]}
        onFillComposer={() => undefined}
      />,
    );
    expect(tplHtml).toContain('Deploy web');
  });
});
