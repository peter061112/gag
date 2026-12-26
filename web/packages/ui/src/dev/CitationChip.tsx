import { useEffect, useRef, useState } from 'react';
import {
  isSafeRelativePath,
  validateUrl,
  type EscapeChain,
  type UrlGuardOptions,
  type WorkbenchEscapeLevel,
} from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconFile, IconLink } from '../icons.js';
import { GagPortal } from '../portal.js';

export const CITATION_LEAVE_GRACE_MS = 250;

export type CitationKind = 'code' | 'kb' | 'service' | 'ticket' | 'url';

export interface CodeCitationItem {
  id: string;
  kind: 'code';
  path: string;
  line_start?: number;
  line_end?: number;
  ref?: string;
  sha?: string;
  snippet?: string;
}

export interface KbCitationItem {
  id: string;
  kind: 'kb';
  title: string;
  similarity?: number;
  snippet?: string;
  url: string;
}

export interface ServiceCitationItem {
  id: string;
  kind: 'service';
  service_id: string;
  name: string;
  env?: string;
  status?: string;
  url?: string;
}

export interface TicketCitationItem {
  id: string;
  kind: 'ticket';
  ticket_id: string;
  title: string;
  status?: string;
  snippet?: string;
  url?: string;
}

export interface UrlCitationItem {
  id: string;
  kind: 'url';
  title: string;
  domain?: string;
  snippet?: string;
  url: string;
}

export type CitationItem =
  | CodeCitationItem
  | KbCitationItem
  | ServiceCitationItem
  | TicketCitationItem
  | UrlCitationItem;

export type CitationGuardResult =
  | { ok: true; safeUrl?: string; safePath?: string }
  | { ok: false; reason: 'unsafe_url' | 'unsafe_path' };

/**
 * Enforces 100% `urlGuard` and `pathGuard` on all 5 citation types, blocking
 * `javascript:`, `file:`, `data:`, `vbscript:`, `../`, `%2e%2e`, NUL bytes,
 * and stripping sensitive query parameters (`token`, `api_key`, etc.) (FUN-147 §5.2).
 */
export function validateCitation(
  item: CitationItem,
  urlGuardOptions?: UrlGuardOptions,
): CitationGuardResult {
  if (item.kind === 'code') {
    if (!isSafeRelativePath(item.path)) {
      return { ok: false, reason: 'unsafe_path' };
    }
    return { ok: true, safePath: item.path };
  }

  if (item.url) {
    const res = validateUrl(item.url, urlGuardOptions);
    if (!res.ok) {
      return { ok: false, reason: 'unsafe_url' };
    }
    return { ok: true, safeUrl: res.sanitizedUrl };
  }

  return { ok: true };
}

export function formatCodeCitationRange(item: CodeCitationItem): string {
  if (item.line_start === undefined) return item.path;
  if (item.line_end !== undefined && item.line_end !== item.line_start) {
    return `${item.path}:L${item.line_start}-L${item.line_end}`;
  }
  return `${item.path}:L${item.line_start}`;
}

export interface CitationChipProps {
  citation: CitationItem;
  index?: number;
  inlineMarker?: boolean;
  initialPreviewOpen?: boolean;
  urlGuardOptions?: UrlGuardOptions;
  escapeChain?: EscapeChain<WorkbenchEscapeLevel>;
  onJumpCode?: (citation: CodeCitationItem) => void;
}

/**
 * Standardized citation chip & `[1]` inline marker with Portal hover/focus
 * preview card (250ms leave grace, Escape focus restore) and strict
 * urlGuard/pathGuard enforcement (FUN-147 §5).
 */
export function CitationChip({
  citation,
  index,
  inlineMarker = false,
  initialPreviewOpen = false,
  urlGuardOptions,
  escapeChain,
  onJumpCode,
}: CitationChipProps) {
  const t = useGagT();
  const guard = validateCitation(citation, urlGuardOptions);

  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const [pinned, setPinned] = useState(initialPreviewOpen);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const leaveTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const previewOpen = hovered || focused || pinned;

  useEffect(() => {
    return () => {
      if (leaveTimerRef.current) clearTimeout(leaveTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (!previewOpen || !escapeChain) return;
    return escapeChain.register(
      'more',
      () => {
        setHovered(false);
        setFocused(false);
        setPinned(false);
        return true;
      },
      { restoreFocus: () => triggerRef.current?.focus() },
    );
  }, [previewOpen, escapeChain]);

  if (!guard.ok) {
    return (
      <span
        className="gag-badge gag-badge-danger"
        data-citation-blocked="true"
        data-citation-block-reason={guard.reason}
      >
        {guard.reason === 'unsafe_path'
          ? t('Blocked unsafe path')
          : t('Blocked unsafe link')}
      </span>
    );
  }

  function enter() {
    if (leaveTimerRef.current) {
      clearTimeout(leaveTimerRef.current);
      leaveTimerRef.current = null;
    }
    setHovered(true);
  }

  function scheduleLeave() {
    if (leaveTimerRef.current) clearTimeout(leaveTimerRef.current);
    leaveTimerRef.current = setTimeout(() => {
      setHovered(false);
    }, CITATION_LEAVE_GRACE_MS);
  }

  function getChipLabel(): string {
    if (inlineMarker && index !== undefined) {
      return `[${index}]`;
    }
    switch (citation.kind) {
      case 'code':
        return formatCodeCitationRange(citation);
      case 'kb':
        return citation.title;
      case 'service':
        return `${citation.name} (${citation.service_id})`;
      case 'ticket':
        return `${citation.ticket_id} ${citation.title}`;
      case 'url':
        return citation.domain ? `${citation.domain} · ${citation.title}` : citation.title;
    }
  }

  return (
    <span
      style={{ position: 'relative', display: 'inline-flex' }}
      onMouseEnter={enter}
      onMouseLeave={scheduleLeave}
    >
      <button
        ref={triggerRef}
        type="button"
        className="gag-chip"
        aria-expanded={previewOpen}
        aria-haspopup="dialog"
        data-citation-chip={citation.id}
        data-citation-kind={citation.kind}
        onFocus={() => setFocused(true)}
        onBlur={() => setFocused(false)}
        onClick={() => {
          if (citation.kind === 'code') {
            onJumpCode?.(citation);
          } else {
            setPinned((prev) => !prev);
          }
        }}
      >
        {citation.kind === 'code' ? <IconFile size={12} /> : <IconLink size={12} />}
        <span>{getChipLabel()}</span>
      </button>

      {previewOpen ? (
        <GagPortal>
          <div
            className="gag-popover"
            role="dialog"
            aria-label={getChipLabel()}
            data-citation-preview={citation.id}
            onMouseEnter={enter}
            onMouseLeave={scheduleLeave}
          >
            {citation.kind === 'code' ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <strong style={{ fontFamily: 'var(--gag-font-mono)', fontSize: 'var(--gag-text-xs)' }}>
                  {formatCodeCitationRange(citation)}
                </strong>
                {citation.ref || citation.sha ? (
                  <span className="gag-badge">
                    {citation.ref ?? 'HEAD'}@{citation.sha ?? ''}
                  </span>
                ) : null}
                {citation.snippet ? (
                  <div className="gag-code-block">
                    <pre>{citation.snippet}</pre>
                  </div>
                ) : null}
              </div>
            ) : null}

            {citation.kind === 'kb' ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <strong>{citation.title}</strong>
                {citation.similarity !== undefined ? (
                  <span className="gag-badge gag-badge-accent gag-tabular">
                    {(citation.similarity * 100).toFixed(0)}%
                  </span>
                ) : null}
                {citation.snippet ? <p style={{ margin: 0 }}>{citation.snippet}</p> : null}
              </div>
            ) : null}

            {citation.kind === 'service' ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <strong>{citation.name}</strong>
                <div style={{ display: 'flex', gap: '6px' }}>
                  <span className="gag-badge">{citation.service_id}</span>
                  {citation.env ? <span className="gag-badge">{citation.env}</span> : null}
                  {citation.status ? (
                    <span className="gag-badge gag-badge-success">{citation.status}</span>
                  ) : null}
                </div>
              </div>
            ) : null}

            {citation.kind === 'ticket' ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <strong>
                  {citation.ticket_id} · {citation.title}
                </strong>
                {citation.status ? <span className="gag-badge">{citation.status}</span> : null}
                {citation.snippet ? <p style={{ margin: 0 }}>{citation.snippet}</p> : null}
              </div>
            ) : null}

            {citation.kind === 'url' ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <strong>{citation.title}</strong>
                {citation.domain ? (
                  <span className="gag-badge">{citation.domain}</span>
                ) : null}
                {citation.snippet ? <p style={{ margin: 0 }}>{citation.snippet}</p> : null}
              </div>
            ) : null}

            {guard.safeUrl ? (
              <div style={{ marginTop: '8px' }}>
                <a
                  href={guard.safeUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  style={{ color: 'var(--gag-ai-accent-hover)', fontSize: 'var(--gag-text-xs)' }}
                >
                  {t('Open in new tab')}
                </a>
              </div>
            ) : null}
          </div>
        </GagPortal>
      ) : null}
    </span>
  );
}

export interface CitationChipBarProps {
  citations: readonly CitationItem[];
  urlGuardOptions?: UrlGuardOptions;
  escapeChain?: EscapeChain<WorkbenchEscapeLevel>;
  onJumpCode?: (citation: CodeCitationItem) => void;
}

export function CitationChipBar({
  citations,
  urlGuardOptions,
  escapeChain,
  onJumpCode,
}: CitationChipBarProps) {
  const t = useGagT();
  if (citations.length === 0) return null;

  return (
    <div
      data-citation-chip-bar="true"
      aria-label={t('Sources')}
      style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap', marginTop: '8px' }}
    >
      <span style={{ fontSize: 'var(--gag-text-xs)', color: 'var(--gag-text-3)' }}>
        {t('Sources')}:
      </span>
      {citations.map((item, idx) => (
        <CitationChip
          key={item.id}
          citation={item}
          index={idx + 1}
          urlGuardOptions={urlGuardOptions}
          escapeChain={escapeChain}
          onJumpCode={onJumpCode}
        />
      ))}
    </div>
  );
}
