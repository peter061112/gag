import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  CitationChip,
  CitationChipBar,
  CodeDiffView,
  TERMINAL_PREVIEW_CAP_BYTES,
  TerminalOutputCard,
  WorkspaceFileTree,
  buildFileTreeIndex,
  buildTerminalWindow,
  computeVirtualWindow,
  computeWordDiff,
  filterFileTreeIndex,
  flattenDiffRows,
  parseAnsiLine,
  parseFileLineJump,
  validateCitation,
  type CitationItem,
  type DiffFile,
  type FileTreeNode,
} from '../index.js';

describe('FUN-147 CodeDiffView, WorkspaceFileTree, TerminalOutputCard, and CitationChip', () => {
  it('virtualizes 10,000-line diff strictly to <= 80 active DOM rows and handles split fallback + conflicts', () => {
    const tenThousandLines = Array.from({ length: 10_000 }, (_, idx) => ({
      kind: (idx % 2 === 0 ? 'add' : 'del') as 'add' | 'del',
      oldLine: idx % 2 === 0 ? undefined : idx + 1,
      newLine: idx % 2 === 0 ? idx + 1 : undefined,
      text: `const line_${idx} = ${idx};`,
    }));

    const bigFile: DiffFile = {
      path: 'src/huge.ts',
      status: 'M',
      hunks: [
        {
          id: 'h1',
          header: '@@ -1,5000 +1,5000 @@',
          oldStart: 1,
          newStart: 1,
          lines: tenThousandLines,
        },
      ],
      conflicts: [
        { id: 'c1', filePath: 'src/huge.ts', ours: 'const v = 1;', base: 'const v = 0;', theirs: 'const v = 2;' },
      ],
    };

    const win = computeVirtualWindow(10_001, 40_000, 480);
    expect(win.visibleCount).toBeLessThanOrEqual(80);

    const html = renderToStaticMarkup(
      <CodeDiffView
        files={[bigFile]}
        initialMode="split"
        containerWidth={560}
        onAcceptFile={() => undefined}
        onRejectFile={() => undefined}
        onAcceptHunk={() => undefined}
        onRejectHunk={() => undefined}
      />,
    );
    expect(html).toContain('data-diff-mode="unified"');
    expect(html).toContain('data-diff-narrow-fallback="true"');
    expect(html).toContain('data-conflict-block="c1"');

    const rowMatches = html.match(/data-diff-row="/g) ?? [];
    expect(rowMatches.length).toBeGreaterThan(0);
    expect(rowMatches.length).toBeLessThanOrEqual(80);

    // Context collapsing (> 6 unchanged lines)
    const contextLines = Array.from({ length: 12 }, (_, idx) => ({
      kind: 'context' as const,
      oldLine: idx + 1,
      newLine: idx + 1,
      text: `ctx ${idx}`,
    }));
    const flattened = flattenDiffRows({
      path: 'src/ctx.ts',
      status: 'M',
      hunks: [{ id: 'h1', header: '@@ -1,12 +1,12 @@', oldStart: 1, newStart: 1, lines: contextLines }],
    });
    expect(flattened.some((r) => r.type === 'fold' && r.hiddenCount === 6)).toBe(true);

    const wd = computeWordDiff('const foo = 1;', 'const bar = 1;');
    expect(wd.newTokens.some((t) => t.changed && t.text === 'bar')).toBe(true);
  });

  it('filters 2,000 WorkspaceFileTree nodes in < 50ms and renders WAI-ARIA treeview + status badges', () => {
    const dirs: FileTreeNode[] = Array.from({ length: 40 }, (_, d) => ({
      path: `pkg/mod-${d}`,
      name: `mod-${d}`,
      kind: 'dir',
      children: Array.from({ length: 49 }, (_, f) => ({
        path: `pkg/mod-${d}/file-${f}.ts`,
        name: `file-${f}.ts`,
        kind: 'file',
        status: f === 0 ? 'M' : f === 1 ? 'A' : f === 2 ? 'D' : f === 3 ? '?' : undefined,
      })),
    }));
    // 40 dirs + 40*49 = 2,000 nodes
    const index = buildFileTreeIndex(dirs);
    expect(index.entries.length).toBe(2000);
    expect(index.dirtyDirPaths.has('pkg/mod-0')).toBe(true);

    const t0 = performance.now();
    const filtered = filterFileTreeIndex(index, 'mod-39/file-48');
    const elapsedMs = performance.now() - t0;

    expect(elapsedMs).toBeLessThan(50);
    expect(filtered.matchedPaths.has('pkg/mod-39/file-48.ts')).toBe(true);
    expect(filtered.autoExpandPaths.has('pkg/mod-39')).toBe(true);

    expect(parseFileLineJump('src/core/engine.go:L42-L60')).toEqual({
      path: 'src/core/engine.go',
      lineStart: 42,
      lineEnd: 60,
    });
    expect(parseFileLineJump('../../etc/shadow:L1')).toBeNull();
    expect(parseFileLineJump('%2e%2e%2fsecret:L1')).toBeNull();

    const treeHtml = renderToStaticMarkup(
      <WorkspaceFileTree
        nodes={dirs.slice(0, 1)}
        initialExpandedPaths={['pkg/mod-0']}
        highlightedTarget={{ path: 'pkg/mod-0/file-0.ts', lineStart: 42, lineEnd: 60 }}
      />,
    );
    expect(treeHtml).toContain('role="tree"');
    expect(treeHtml).toContain('role="treeitem"');
    expect(treeHtml).toContain('data-file-status="M"');
    expect(treeHtml).toContain('data-file-status="A"');
    expect(treeHtml).toContain('data-file-status="D"');
    expect(treeHtml).toContain('data-file-status="?"');
    expect(treeHtml).toContain('pkg/mod-0/file-0.ts:L42-L60');
  });

  it('strips OSC 8/52, escapes XSS payloads cleanly in TerminalOutputCard, and folds 192KB logs to 64KB tail with lossless full text', () => {
    const hostile =
      '\u001b]8;;javascript:alert(1)\u0007click\u001b]8;;\u0007 ' +
      '\u001b]52;c;cHduZWQ=\u0007' +
      '\u001b[1;31m<script>alert(1)</script><img src=x onerror=alert(1)>\u001b[0m';
    const spans = parseAnsiLine(hostile);
    expect(spans.some((s) => s.style.bold && s.style.fgColor === 'var(--gag-ansi-red)')).toBe(true);
    const joined = spans.map((s) => s.text).join('');
    expect(joined).not.toContain('javascript:alert(1)');
    expect(joined).not.toContain('cHduZWQ=');

    const cardHtml = renderToStaticMarkup(
      <TerminalOutputCard
        command="cat hostile.log"
        chunks={[{ stream: 'stderr', text: `${hostile}\n` }]}
        exitCode={1}
        durationMs={340}
      />,
    );
    // React escapes raw HTML tags safely
    expect(cardHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(cardHtml).not.toContain('<script>alert(1)</script>');
    expect(cardHtml).not.toContain('<img src=x');
    expect(cardHtml).toContain('gag-terminal-line-stderr');
    expect(cardHtml).toContain('exit 1');

    // 192 KB streaming log -> <= 64 KB visible DOM window, full raw text lossless
    const line100 = `${'L'.repeat(99)}\n`;
    const bigPayload = line100.repeat(1967); // ~196.7 KB
    const win = buildTerminalWindow([{ stream: 'stdout', text: bigPayload }]);
    expect(win.truncated).toBe(true);
    expect(win.visibleBytes).toBeLessThanOrEqual(TERMINAL_PREVIEW_CAP_BYTES);
    expect(win.allRawText).toBe(bigPayload);
    expect(win.allRawText.length).toBe(bigPayload.length);
  });

  it('validates all 5 citation types and blocks javascript:, file:, ../, %2e%2e, and strips sensitive query params', () => {
    const goodCitations: CitationItem[] = [
      {
        id: 'c1',
        kind: 'code',
        path: 'src/core/engine.go',
        line_start: 42,
        line_end: 60,
        ref: 'main',
        sha: 'a1b2c3d',
        snippet: 'func Run() {}',
      },
      {
        id: 'c2',
        kind: 'kb',
        title: 'Architecture Guide',
        similarity: 0.94,
        snippet: 'Details',
        url: 'https://kb.example.com/doc?token=abc&page=2',
      },
      {
        id: 'c3',
        kind: 'service',
        service_id: 'svc-9',
        name: 'payments',
        env: 'prod',
        status: 'healthy',
        url: 'https://console.example.com/svc-9',
      },
      {
        id: 'c4',
        kind: 'ticket',
        ticket_id: 'INC-88',
        title: 'Latency spike',
        status: 'open',
      },
      {
        id: 'c5',
        kind: 'url',
        title: 'Docs',
        domain: 'docs.example.com',
        url: 'https://docs.example.com/guide',
      },
    ];

    const kbGuard = validateCitation(goodCitations[1]!);
    expect(kbGuard).toEqual({
      ok: true,
      safeUrl: 'https://kb.example.com/doc?page=2',
    });

    // Malicious payloads must be blocked
    expect(
      validateCitation({ id: 'b1', kind: 'url', title: 'x', url: 'javascript:alert(1)' }).ok,
    ).toBe(false);
    expect(
      validateCitation({ id: 'b2', kind: 'url', title: 'x', url: 'file:///etc/passwd' }).ok,
    ).toBe(false);
    expect(
      validateCitation({ id: 'b3', kind: 'code', path: '../../etc/shadow' }).ok,
    ).toBe(false);
    expect(
      validateCitation({ id: 'b4', kind: 'code', path: '%2e%2e%2fsecret' }).ok,
    ).toBe(false);

    const barHtml = renderToStaticMarkup(
      <CitationChipBar citations={goodCitations} />,
    );
    expect(barHtml).toContain('src/core/engine.go:L42-L60');
    expect(barHtml).toContain('Architecture Guide');
    expect(barHtml).toContain('INC-88 Latency spike');

    const previewHtml = renderToStaticMarkup(
      <CitationChip citation={goodCitations[0]!} initialPreviewOpen />,
    );
    expect(previewHtml).toContain('main@a1b2c3d');

    const blockedHtml = renderToStaticMarkup(
      <CitationChip
        citation={{ id: 'b5', kind: 'url', title: 'bad', url: 'javascript:alert(1)' }}
      />,
    );
    expect(blockedHtml).toContain('data-citation-blocked="true"');
    expect(blockedHtml).not.toContain('href=');
  });
});
