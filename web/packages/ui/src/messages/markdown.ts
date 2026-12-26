import { validateUrl, type UrlGuardOptions } from '@gag/ui-core';

export const MARKDOWN_FAST_FALLBACK_BYTES = 64 * 1024;

const TRAILING_PUNCT_RE = /[。，；：！？、）】》」』”’.,;:!?]+$/;

/**
 * Strips trailing CJK and ASCII sentence punctuation from bare autolinks so
 * constructs like `见https://example.com。` preserve a clean URL (FUN-124 §4.1.1).
 */
export function trimAutolink(rawUrl: string): { url: string; trailing: string } {
  let url = rawUrl;
  let trailing = '';

  const punctMatch = TRAILING_PUNCT_RE.exec(url);
  if (punctMatch) {
    trailing = punctMatch[0] + trailing;
    url = url.slice(0, url.length - punctMatch[0].length);
  }

  // Balance trailing ')' if there are more ')' than '(' inside the URL.
  while (url.endsWith(')')) {
    const opens = (url.match(/\(/g) ?? []).length;
    const closes = (url.match(/\)/g) ?? []).length;
    if (closes > opens) {
      url = url.slice(0, -1);
      trailing = ')' + trailing;
    } else {
      break;
    }
  }

  return { url, trailing };
}

/**
 * Clamps heading levels inside chat messages (`h1 -> h3`, `h2 -> h4`, `h3 -> h5`,
 * `h4+ -> h6`) so assistant markdown never breaks document heading outline.
 */
export function clampHeadingLevel(level: number): 3 | 4 | 5 | 6 {
  const mapped = Math.max(1, Math.min(6, level)) + 2;
  if (mapped <= 3) return 3;
  if (mapped === 4) return 4;
  if (mapped === 5) return 5;
  return 6;
}

export type InlineNode =
  | { type: 'text'; text: string }
  | { type: 'code'; code: string }
  | { type: 'strong'; text: string }
  | { type: 'em'; text: string }
  | { type: 'del'; text: string }
  | { type: 'link'; href: string; label: string }
  | { type: 'citation'; index: number };

const INLINE_TOKEN_RE =
  /(`[^`]+`)|(<a\b([^>]*)>([\s\S]*?)<\/a>)|(\[([^\]]+)\]\(([^)]+)\))|(\[(\d+)\])|(https?:\/\/[^\s<>()]+)|(\*\*([^*]+)\*\*)|(~~([^~]+)~~)|(\*([^*]+)\*)/gi;

const HREF_ATTR_RE = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i;

/**
 * Parses inline markdown plus raw HTML `<a href>` outside code spans, normalizing
 * links strictly through `urlGuard`, stripping all inline event attributes like
 * `onclick`, and blocking dangerous protocols (FUN-124 §4.1.5).
 */
export function parseInlineNodes(
  input: string,
  urlGuardOptions?: UrlGuardOptions,
): InlineNode[] {
  const nodes: InlineNode[] = [];
  let lastIdx = 0;

  INLINE_TOKEN_RE.lastIndex = 0;
  let match: RegExpExecArray | null = INLINE_TOKEN_RE.exec(input);
  while (match !== null) {
    if (match.index > lastIdx) {
      nodes.push({ type: 'text', text: input.slice(lastIdx, match.index) });
    }

    if (match[1]) {
      // Inline code span
      nodes.push({ type: 'code', code: match[1].slice(1, -1) });
    } else if (match[2]) {
      // Raw HTML <a ...>label</a> outside code blocks: strip all unsafe attrs & validate href
      const attrs = match[3] ?? '';
      const rawLabel = (match[4] ?? '').replace(/<[^>]*>/g, '');
      const hrefMatch = HREF_ATTR_RE.exec(attrs);
      const rawHref = hrefMatch?.[1] ?? hrefMatch?.[2] ?? hrefMatch?.[3] ?? '';
      const checked = validateUrl(rawHref, urlGuardOptions);
      if (checked.ok) {
        nodes.push({
          type: 'link',
          href: checked.sanitizedUrl,
          label: rawLabel || checked.sanitizedUrl,
        });
      } else {
        nodes.push({ type: 'text', text: rawLabel });
      }
    } else if (match[5]) {
      // Markdown [label](url)
      const label = match[6] ?? '';
      const rawHref = match[7] ?? '';
      const checked = validateUrl(rawHref, urlGuardOptions);
      if (checked.ok) {
        nodes.push({ type: 'link', href: checked.sanitizedUrl, label });
      } else {
        nodes.push({ type: 'text', text: label });
      }
    } else if (match[8]) {
      // Inline citation marker [1]
      const index = Number(match[9]);
      nodes.push({ type: 'citation', index });
    } else if (match[10]) {
      // Bare autolink with CJK-safe trimAutolink
      const trimmed = trimAutolink(match[10]);
      const checked = validateUrl(trimmed.url, urlGuardOptions);
      if (checked.ok) {
        nodes.push({
          type: 'link',
          href: checked.sanitizedUrl,
          label: checked.sanitizedUrl,
        });
      } else {
        nodes.push({ type: 'text', text: trimmed.url });
      }
      if (trimmed.trailing) {
        nodes.push({ type: 'text', text: trimmed.trailing });
      }
    } else if (match[11]) {
      nodes.push({ type: 'strong', text: match[12] ?? '' });
    } else if (match[13]) {
      nodes.push({ type: 'del', text: match[14] ?? '' });
    } else if (match[15]) {
      nodes.push({ type: 'em', text: match[16] ?? '' });
    }

    lastIdx = match.index + match[0].length;
    match = INLINE_TOKEN_RE.exec(input);
  }

  if (lastIdx < input.length) {
    nodes.push({ type: 'text', text: input.slice(lastIdx) });
  }

  return nodes;
}

export type MarkdownBlock =
  | { type: 'heading'; level: 3 | 4 | 5 | 6; text: string }
  | { type: 'code'; language: string; code: string }
  | { type: 'table'; headers: string[]; rows: string[][] }
  | { type: 'list'; ordered: boolean; items: string[] }
  | { type: 'blockquote'; text: string }
  | { type: 'paragraph'; text: string };

function splitTableRow(line: string): string[] {
  const trimmed = line.trim().replace(/^\|/, '').replace(/\|$/, '');
  return trimmed.split('|').map((cell) => cell.trim());
}

function isTableSeparator(line: string): boolean {
  return /^\s*\|?(\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?\s*$/.test(line);
}

export function parseMarkdownBlocks(markdown: string): MarkdownBlock[] {
  const lines = markdown.replace(/\r\n/g, '\n').split('\n');
  const blocks: MarkdownBlock[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i]!;
    if (line.trim().length === 0) {
      i += 1;
      continue;
    }

    // Fenced code block
    const fenceMatch = /^```([a-zA-Z0-9_+-]*)\s*$/.exec(line.trim());
    if (fenceMatch) {
      const language = fenceMatch[1] ?? '';
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i]!.trim().startsWith('```')) {
        codeLines.push(lines[i]!);
        i += 1;
      }
      if (i < lines.length) i += 1;
      blocks.push({ type: 'code', language, code: codeLines.join('\n') });
      continue;
    }

    // Heading
    const headingMatch = /^(#{1,6})\s+(.+)$/.exec(line.trim());
    if (headingMatch) {
      blocks.push({
        type: 'heading',
        level: clampHeadingLevel(headingMatch[1]!.length),
        text: headingMatch[2]!.trim(),
      });
      i += 1;
      continue;
    }

    // GFM Table
    if (
      line.includes('|') &&
      i + 1 < lines.length &&
      isTableSeparator(lines[i + 1]!)
    ) {
      const headers = splitTableRow(line);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i]!.includes('|') && lines[i]!.trim().length > 0) {
        rows.push(splitTableRow(lines[i]!));
        i += 1;
      }
      blocks.push({ type: 'table', headers, rows });
      continue;
    }

    // Blockquote
    if (line.trimStart().startsWith('>')) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i]!.trimStart().startsWith('>')) {
        quoteLines.push(lines[i]!.trimStart().replace(/^>\s?/, ''));
        i += 1;
      }
      blocks.push({ type: 'blockquote', text: quoteLines.join('\n') });
      continue;
    }

    // Unordered or ordered list
    const ulMatch = /^\s*[-*+]\s+(.+)$/.exec(line);
    const olMatch = /^\s*\d+\.\s+(.+)$/.exec(line);
    if (ulMatch || olMatch) {
      const ordered = Boolean(olMatch);
      const items: string[] = [];
      while (i < lines.length) {
        const cur = lines[i]!;
        const m = ordered
          ? /^\s*\d+\.\s+(.+)$/.exec(cur)
          : /^\s*[-*+]\s+(.+)$/.exec(cur);
        if (!m) break;
        items.push(m[1]!);
        i += 1;
      }
      blocks.push({ type: 'list', ordered, items });
      continue;
    }

    // Paragraph
    const paraLines: string[] = [];
    while (
      i < lines.length &&
      lines[i]!.trim().length > 0 &&
      !lines[i]!.trim().startsWith('```') &&
      !/^#{1,6}\s+/.test(lines[i]!.trim())
    ) {
      paraLines.push(lines[i]!);
      i += 1;
    }
    blocks.push({ type: 'paragraph', text: paraLines.join('\n') });
  }

  return blocks;
}
