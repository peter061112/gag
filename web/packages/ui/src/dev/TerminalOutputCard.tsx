import { useEffect, useMemo, useRef, useState } from 'react';
import { createScrollEngine, validateUrl, type UrlGuardOptions } from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import {
  IconCheck,
  IconChevronDown,
  IconCopy,
  IconDownload,
  IconTerminal,
} from '../icons.js';
import { COPY_FEEDBACK_MS } from '../rail/ArtifactCards.js';
import {
  TERMINAL_PREVIEW_CAP_BYTES,
  buildTerminalWindow,
  type TerminalChunk,
} from './ansiParser.js';

export type StreamFilterMode = 'all' | 'stdout' | 'stderr';

export interface TerminalOutputCardProps {
  command: string;
  chunks: readonly TerminalChunk[];
  exitCode?: number | null;
  durationMs?: number;
  streaming?: boolean;
  fullLogDownloadUrl?: string;
  urlGuardOptions?: UrlGuardOptions;
  maxPreviewBytes?: number;
  onDownloadFullLog?: (fullRawLog: string) => void;
}

/**
 * Streaming TerminalOutputCard built strictly with pure React `<span>` trees
 * (ZERO innerHTML APIs), stripping OSC 8/52 and escaping raw HTML tags,
 * supporting stdout/stderr filter, 32px sticky scroll, 64KB tail folding,
 * lossless full log download, and 1.8s copy feedback (FUN-147 §4).
 */
export function TerminalOutputCard({
  command,
  chunks,
  exitCode = null,
  durationMs,
  streaming = false,
  fullLogDownloadUrl,
  urlGuardOptions,
  maxPreviewBytes = TERMINAL_PREVIEW_CAP_BYTES,
  onDownloadFullLog,
}: TerminalOutputCardProps) {
  const t = useGagT();
  const [streamFilter, setStreamFilter] = useState<StreamFilterMode>('all');
  const [copiedKind, setCopiedKind] = useState<'cmd' | 'out' | null>(null);
  const scrollEngine = useMemo(() => createScrollEngine(), []);
  const [scrollSnap, setScrollSnap] = useState(() => scrollEngine.getSnapshot());
  const bodyRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => scrollEngine.subscribe(setScrollSnap), [scrollEngine]);

  useEffect(() => {
    if (!copiedKind) return;
    const timer = setTimeout(() => setCopiedKind(null), COPY_FEEDBACK_MS);
    return () => clearTimeout(timer);
  }, [copiedKind]);

  const terminalWindow = useMemo(
    () => buildTerminalWindow(chunks, maxPreviewBytes),
    [chunks, maxPreviewBytes],
  );

  const filteredLines = useMemo(() => {
    if (streamFilter === 'all') return terminalWindow.visibleLines;
    return terminalWindow.visibleLines.filter(
      (line) => line.stream === streamFilter,
    );
  }, [terminalWindow.visibleLines, streamFilter]);

  useEffect(() => {
    const el = bodyRef.current;
    if (!el) return;
    const growth = scrollEngine.onContentGrowth({
      scrollTop: el.scrollTop,
      scrollHeight: el.scrollHeight,
      clientHeight: el.clientHeight,
    });
    if (growth.shouldScrollToBottom && growth.targetScrollTop !== null) {
      el.scrollTop = growth.targetScrollTop;
    }
  }, [filteredLines.length, scrollEngine]);

  const safeDownloadHref = useMemo(() => {
    if (!fullLogDownloadUrl) return null;
    const res = validateUrl(fullLogDownloadUrl, urlGuardOptions);
    return res.ok ? res.sanitizedUrl : null;
  }, [fullLogDownloadUrl, urlGuardOptions]);

  function handleDownload() {
    if (onDownloadFullLog) {
      onDownloadFullLog(terminalWindow.allRawText);
      return;
    }
    if (typeof window !== 'undefined' && typeof Blob !== 'undefined') {
      const blob = new Blob([terminalWindow.allRawText], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'terminal-output.log';
      a.click();
      URL.revokeObjectURL(url);
    }
  }

  return (
    <section
      className="gag-card"
      data-terminal-output-card="true"
      data-terminal-truncated={terminalWindow.truncated ? 'true' : 'false'}
      data-terminal-total-bytes={terminalWindow.totalBytes}
      data-terminal-visible-bytes={terminalWindow.visibleBytes}
    >
      <div className="gag-card-header" style={{ flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <IconTerminal size={14} />
          <code style={{ fontFamily: 'var(--gag-font-mono)', fontSize: 'var(--gag-text-xs)' }}>
            {command}
          </code>
          {durationMs !== undefined ? (
            <span className="gag-badge gag-tabular">
              {(durationMs / 1000).toFixed(2)}s
            </span>
          ) : null}
          {exitCode !== null ? (
            <span
              className={
                exitCode === 0
                  ? 'gag-badge gag-badge-success gag-tabular'
                  : 'gag-badge gag-badge-danger gag-tabular'
              }
              data-exit-code={exitCode}
            >
              exit {exitCode}
            </span>
          ) : streaming ? (
            <span className="gag-badge gag-badge-accent">{t('In progress')}</span>
          ) : null}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '4px', flexWrap: 'wrap' }}>
          {(['all', 'stdout', 'stderr'] as const).map((mode) => (
            <button
              key={mode}
              type="button"
              className="gag-chip"
              aria-pressed={streamFilter === mode}
              onClick={() => setStreamFilter(mode)}
            >
              {mode === 'all' ? t('All streams') : mode}
            </button>
          ))}

          <button
            type="button"
            className="gag-btn gag-btn-sm"
            onClick={() => {
              if (typeof navigator !== 'undefined' && navigator.clipboard) {
                void navigator.clipboard.writeText(command);
              }
              setCopiedKind('cmd');
            }}
          >
            {copiedKind === 'cmd' ? <IconCheck size={12} /> : <IconCopy size={12} />}
            <span>{copiedKind === 'cmd' ? t('Copied') : t('Copy command')}</span>
          </button>

          <button
            type="button"
            className="gag-btn gag-btn-sm"
            onClick={() => {
              if (typeof navigator !== 'undefined' && navigator.clipboard) {
                void navigator.clipboard.writeText(terminalWindow.allRawText);
              }
              setCopiedKind('out');
            }}
          >
            {copiedKind === 'out' ? <IconCheck size={12} /> : <IconCopy size={12} />}
            <span>{copiedKind === 'out' ? t('Copied') : t('Copy output')}</span>
          </button>
        </div>
      </div>

      {terminalWindow.truncated ? (
        <div
          className="gag-banner gag-banner-warning"
          data-terminal-fold-banner="true"
        >
          <span className="gag-tabular">
            {t('Output truncated at 64KB', {
              bytes: terminalWindow.foldedBytes.toLocaleString(),
            })}
          </span>
          {safeDownloadHref ? (
            <a
              className="gag-btn gag-btn-sm"
              href={safeDownloadHref}
              download="terminal-output.log"
              rel="noopener noreferrer"
              data-download-full-log="true"
            >
              <IconDownload size={12} />
              <span>{t('Download full log')}</span>
            </a>
          ) : (
            <button
              type="button"
              className="gag-btn gag-btn-sm"
              onClick={handleDownload}
              data-download-full-log="true"
            >
              <IconDownload size={12} />
              <span>{t('Download full log')}</span>
            </button>
          )}
        </div>
      ) : null}

      <div
        ref={bodyRef}
        className="gag-terminal-body"
        role="log"
        aria-live="off"
        onScroll={(e) => {
          const el = e.currentTarget;
          scrollEngine.onScroll({
            scrollTop: el.scrollTop,
            scrollHeight: el.scrollHeight,
            clientHeight: el.clientHeight,
          });
        }}
      >
        {filteredLines.map((line) => (
          <div
            key={line.index}
            className={
              line.stream === 'stderr'
                ? 'gag-terminal-line gag-terminal-line-stderr'
                : 'gag-terminal-line'
            }
            data-stream={line.stream}
          >
            <span>
              {line.spans.map((span, sIdx) => (
                <span
                  key={sIdx}
                  style={{
                    fontWeight: span.style.bold ? 700 : undefined,
                    opacity: span.style.dim ? 0.65 : undefined,
                    fontStyle: span.style.italic ? 'italic' : undefined,
                    textDecoration: span.style.underline ? 'underline' : undefined,
                    color: span.style.fgColor,
                    backgroundColor: span.style.bgColor,
                  }}
                >
                  {span.text}
                </span>
              ))}
            </span>
          </div>
        ))}
      </div>

      {scrollSnap.showScrollToBottom ? (
        <div style={{ padding: '6px 12px', display: 'flex', justifyContent: 'flex-end' }}>
          <button
            type="button"
            className="gag-btn gag-btn-sm"
            onClick={() => {
              scrollEngine.scrollToBottom();
              if (bodyRef.current) {
                bodyRef.current.scrollTop = bodyRef.current.scrollHeight;
              }
            }}
          >
            <IconChevronDown size={12} />
            <span>{t('Scroll to bottom')}</span>
          </button>
        </div>
      ) : null}

      <span className="gag-visually-hidden" aria-live="polite">
        {copiedKind ? t('Copied') : ''}
      </span>
    </section>
  );
}
