import { utf8ByteLength } from '@gag/ui-core';

export const TERMINAL_PREVIEW_CAP_BYTES = 64 * 1024;

export interface AnsiStyleState {
  bold: boolean;
  dim: boolean;
  italic: boolean;
  underline: boolean;
  fgColor?: string;
  bgColor?: string;
}

export interface AnsiSpan {
  text: string;
  style: AnsiStyleState;
}

export interface TerminalChunk {
  stream: 'stdout' | 'stderr';
  text: string;
}

export interface TerminalLine {
  index: number;
  stream: 'stdout' | 'stderr';
  rawText: string;
  spans: readonly AnsiSpan[];
}

// Strips OSC sequences (OSC 8 hyperlinks, OSC 52 clipboard, OSC 0/2 title, etc.)
// terminated by BEL (\x07) or ST (\x1b\\), plus DCS/APC/PM control strings.
const OSC_AND_CONTROL_STRING_RE =
  /\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)|\u001b[PX^_][\s\S]*?(?:\u001b\\|$)/g;

// Matches any CSI sequence; only final byte 'm' is SGR, all other CSI sequences are stripped.
const CSI_RE = /\u001b\[([0-9;?]*)([A-Za-z])/g;

const STANDARD_FG_VARS: Readonly<Record<number, string>> = {
  30: 'var(--gag-ansi-black)',
  31: 'var(--gag-ansi-red)',
  32: 'var(--gag-ansi-green)',
  33: 'var(--gag-ansi-yellow)',
  34: 'var(--gag-ansi-blue)',
  35: 'var(--gag-ansi-magenta)',
  36: 'var(--gag-ansi-cyan)',
  37: 'var(--gag-ansi-white)',
  90: 'var(--gag-ansi-black)',
  91: 'var(--gag-ansi-red)',
  92: 'var(--gag-ansi-green)',
  93: 'var(--gag-ansi-yellow)',
  94: 'var(--gag-ansi-blue)',
  95: 'var(--gag-ansi-magenta)',
  96: 'var(--gag-ansi-cyan)',
  97: 'var(--gag-ansi-white)',
};

const STANDARD_BG_VARS: Readonly<Record<number, string>> = {
  40: 'var(--gag-ansi-black)',
  41: 'var(--gag-ansi-red)',
  42: 'var(--gag-ansi-green)',
  43: 'var(--gag-ansi-yellow)',
  44: 'var(--gag-ansi-blue)',
  45: 'var(--gag-ansi-magenta)',
  46: 'var(--gag-ansi-cyan)',
  47: 'var(--gag-ansi-white)',
};

function clampByte(n: number): number {
  return Math.max(0, Math.min(255, Math.round(n)));
}

function color256ToCss(idx: number): string {
  if (idx < 8) return STANDARD_FG_VARS[30 + idx] ?? 'var(--gag-ansi-white)';
  if (idx < 16) return STANDARD_FG_VARS[90 + (idx - 8)] ?? 'var(--gag-ansi-white)';
  if (idx >= 232 && idx <= 255) {
    const g = 8 + (idx - 232) * 10;
    return `rgb(${g}, ${g}, ${g})`;
  }
  const c = idx - 16;
  const r = Math.floor(c / 36) * 51;
  const g = Math.floor((c % 36) / 6) * 51;
  const b = (c % 6) * 51;
  return `rgb(${clampByte(r)}, ${clampByte(g)}, ${clampByte(b)})`;
}

function emptyStyle(): AnsiStyleState {
  return { bold: false, dim: false, italic: false, underline: false };
}

function applySgrCodes(state: AnsiStyleState, rawParams: string): AnsiStyleState {
  const next: AnsiStyleState = { ...state };
  const codes =
    rawParams.length === 0
      ? [0]
      : rawParams.split(';').map((s) => (s === '' ? 0 : Number(s)));

  for (let i = 0; i < codes.length; i += 1) {
    const code = codes[i]!;
    if (Number.isNaN(code)) continue;
    if (code === 0) {
      next.bold = false;
      next.dim = false;
      next.italic = false;
      next.underline = false;
      next.fgColor = undefined;
      next.bgColor = undefined;
    } else if (code === 1) {
      next.bold = true;
    } else if (code === 2) {
      next.dim = true;
    } else if (code === 3) {
      next.italic = true;
    } else if (code === 4) {
      next.underline = true;
    } else if (code === 22) {
      next.bold = false;
      next.dim = false;
    } else if (code === 23) {
      next.italic = false;
    } else if (code === 24) {
      next.underline = false;
    } else if (code === 39) {
      next.fgColor = undefined;
    } else if (code === 49) {
      next.bgColor = undefined;
    } else if (STANDARD_FG_VARS[code]) {
      next.fgColor = STANDARD_FG_VARS[code];
    } else if (STANDARD_BG_VARS[code]) {
      next.bgColor = STANDARD_BG_VARS[code];
    } else if (code === 38 || code === 48) {
      const mode = codes[i + 1];
      if (mode === 5 && codes[i + 2] !== undefined) {
        const css = color256ToCss(codes[i + 2]!);
        if (code === 38) next.fgColor = css;
        else next.bgColor = css;
        i += 2;
      } else if (
        mode === 2 &&
        codes[i + 2] !== undefined &&
        codes[i + 3] !== undefined &&
        codes[i + 4] !== undefined
      ) {
        const css = `rgb(${clampByte(codes[i + 2]!)}, ${clampByte(codes[i + 3]!)}, ${clampByte(codes[i + 4]!)})`;
        if (code === 38) next.fgColor = css;
        else next.bgColor = css;
        i += 4;
      }
    }
  }
  return next;
}

/**
 * Pure ANSI SGR parser stripping OSC 8/52 and non-SGR control sequences while
 * preserving plain text for safe React `<span>` rendering (FUN-147 §4.2).
 */
export function parseAnsiLine(rawInput: string): AnsiSpan[] {
  const withoutOsc = rawInput.replace(OSC_AND_CONTROL_STRING_RE, '');
  const spans: AnsiSpan[] = [];
  let state = emptyStyle();
  let lastIndex = 0;

  CSI_RE.lastIndex = 0;
  let match: RegExpExecArray | null = CSI_RE.exec(withoutOsc);
  while (match !== null) {
    if (match.index > lastIndex) {
      const segment = withoutOsc.slice(lastIndex, match.index);
      if (segment.length > 0) {
        spans.push({ text: segment, style: { ...state } });
      }
    }
    const params = match[1] ?? '';
    const cmd = match[2] ?? '';
    if (cmd === 'm') {
      state = applySgrCodes(state, params);
    }
    lastIndex = match.index + match[0].length;
    match = CSI_RE.exec(withoutOsc);
  }

  if (lastIndex < withoutOsc.length) {
    // Strip any lone stray ESC byte remaining
    const tail = withoutOsc.slice(lastIndex).replace(/\u001b/g, '');
    if (tail.length > 0) {
      spans.push({ text: tail, style: { ...state } });
    }
  }

  return spans.length > 0 ? spans : [{ text: '', style: emptyStyle() }];
}

export interface TerminalWindowSlice {
  visibleLines: TerminalLine[];
  allRawText: string;
  totalBytes: number;
  visibleBytes: number;
  truncated: boolean;
  foldedBytes: number;
  foldedLineCount: number;
}

/**
 * Converts stdout/stderr chunks into parsed lines and enforces the 64 KiB
 * rolling tail DOM window while retaining the 100% lossless full log text.
 */
export function buildTerminalWindow(
  chunks: readonly TerminalChunk[],
  maxBytes = TERMINAL_PREVIEW_CAP_BYTES,
): TerminalWindowSlice {
  const allLines: TerminalLine[] = [];
  let lineIndex = 0;
  let allRawText = '';

  for (const chunk of chunks) {
    allRawText += chunk.text;
    const split = chunk.text.replace(/\r\n/g, '\n').split('\n');
    for (let i = 0; i < split.length; i += 1) {
      const part = split[i]!;
      if (i === split.length - 1 && part.length === 0) {
        continue;
      }
      allLines.push({
        index: lineIndex,
        stream: chunk.stream,
        rawText: part,
        spans: parseAnsiLine(part),
      });
      lineIndex += 1;
    }
  }

  const totalBytes = utf8ByteLength(allRawText);
  if (totalBytes <= maxBytes) {
    return {
      visibleLines: allLines,
      allRawText,
      totalBytes,
      visibleBytes: totalBytes,
      truncated: false,
      foldedBytes: 0,
      foldedLineCount: 0,
    };
  }

  // Keep lines from the tail up to maxBytes
  const kept: TerminalLine[] = [];
  let keptBytes = 0;
  for (let i = allLines.length - 1; i >= 0; i -= 1) {
    const line = allLines[i]!;
    const lineBytes = utf8ByteLength(line.rawText) + 1;
    if (keptBytes + lineBytes > maxBytes && kept.length > 0) {
      break;
    }
    kept.push(line);
    keptBytes += lineBytes;
  }
  kept.reverse();

  return {
    visibleLines: kept,
    allRawText,
    totalBytes,
    visibleBytes: keptBytes,
    truncated: true,
    foldedBytes: Math.max(0, totalBytes - keptBytes),
    foldedLineCount: Math.max(0, allLines.length - kept.length),
  };
}
