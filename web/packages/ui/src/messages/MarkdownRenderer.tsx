import { useEffect, useMemo, useState, type MouseEvent, type ReactNode } from 'react';
import { utf8ByteLength, type UrlGuardOptions } from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconCheck, IconCopy } from '../icons.js';
import { COPY_FEEDBACK_MS } from '../rail/ArtifactCards.js';
import {
  MARKDOWN_FAST_FALLBACK_BYTES,
  parseInlineNodes,
  parseMarkdownBlocks,
  type InlineNode,
} from './markdown.js';

export interface MarkdownRendererProps {
  content: string;
  urlGuardOptions?: UrlGuardOptions;
  fastFallbackBytes?: number;
  renderMermaid?: (source: string) => ReactNode;
  renderCitationMarker?: (index: number) => ReactNode;
  onLinkClick?: (href: string, event: MouseEvent<HTMLAnchorElement>) => void;
  className?: string;
}

/**
 * Pure React element MarkdownRenderer supporting GFM tables,
 * CJK-safe trimAutolink, heading clamp (h1..h3 -> h3..h5), .gag-code-block dark
 * code surface, optional Mermaid slot, >64KB fast <pre> fallback, safe HTML
 * <a href> normalization, and host `onLinkClick` hook (FUN-124 §4.1).
 */
export function MarkdownRenderer({
  content,
  urlGuardOptions,
  fastFallbackBytes = MARKDOWN_FAST_FALLBACK_BYTES,
  renderMermaid,
  renderCitationMarker,
  onLinkClick,
  className,
}: MarkdownRendererProps) {
  const t = useGagT();
  const [expandedFull, setExpandedFull] = useState(false);
  const [copiedCodeIdx, setCopiedCodeIdx] = useState<number | null>(null);

  useEffect(() => {
    if (copiedCodeIdx === null) return;
    const timer = setTimeout(() => setCopiedCodeIdx(null), COPY_FEEDBACK_MS);
    return () => clearTimeout(timer);
  }, [copiedCodeIdx]);

  const byteLen = useMemo(() => utf8ByteLength(content), [content]);
  const useFastFallback = byteLen > fastFallbackBytes && !expandedFull;

  const blocks = useMemo(
    () => (useFastFallback ? [] : parseMarkdownBlocks(content)),
    [content, useFastFallback],
  );

  if (useFastFallback) {
    return (
      <div
        className={className}
        data-markdown-renderer="true"
        data-markdown-fast-fallback="true"
      >
        <div className="gag-banner gag-banner-warning" style={{ marginBottom: '8px' }}>
          <span>{t('Content exceeds 64KB, showing fast preview')}</span>
          <button
            type="button"
            className="gag-btn gag-btn-sm"
            onClick={() => setExpandedFull(true)}
          >
            {t('Show full content')}
          </button>
        </div>
        <pre
          style={{
            whiteSpace: 'pre-wrap',
            wordBreak: 'break-word',
            fontFamily: 'var(--gag-font-mono)',
            fontSize: 'var(--gag-text-xs)',
          }}
        >
          {content}
        </pre>
      </div>
    );
  }

  function renderInline(text: string): ReactNode {
    const nodes: InlineNode[] = parseInlineNodes(text, urlGuardOptions);
    return nodes.map((node, idx) => {
      switch (node.type) {
        case 'text':
          return <span key={idx}>{node.text}</span>;
        case 'code':
          return (
            <code
              key={idx}
              style={{
                fontFamily: 'var(--gag-font-mono)',
                background: 'var(--gag-surface-muted)',
                padding: '1px 4px',
                borderRadius: '4px',
                fontSize: '0.9em',
              }}
            >
              {node.code}
            </code>
          );
        case 'strong':
          return <strong key={idx}>{node.text}</strong>;
        case 'em':
          return <em key={idx}>{node.text}</em>;
        case 'del':
          return <del key={idx}>{node.text}</del>;
        case 'link':
          return (
            <a
              key={idx}
              href={node.href}
              target="_blank"
              rel="noopener noreferrer"
              onClick={(event) => onLinkClick?.(node.href, event)}
              style={{ color: 'var(--gag-ai-accent-hover)' }}
            >
              {node.label}
            </a>
          );
        case 'citation':
          if (renderCitationMarker) {
            return <span key={idx}>{renderCitationMarker(node.index)}</span>;
          }
          return (
            <button
              key={idx}
              type="button"
              className="gag-chip"
              data-inline-citation-index={node.index}
              aria-label={`[${node.index}]`}
            >
              [{node.index}]
            </button>
          );
      }
    });
  }

  return (
    <div
      className={className}
      data-markdown-renderer="true"
      data-markdown-fast-fallback="false"
      style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}
    >
      {blocks.map((block, idx) => {
        switch (block.type) {
          case 'heading': {
            const inner = renderInline(block.text);
            if (block.level === 3) return <h3 key={idx}>{inner}</h3>;
            if (block.level === 4) return <h4 key={idx}>{inner}</h4>;
            if (block.level === 5) return <h5 key={idx}>{inner}</h5>;
            return <h6 key={idx}>{inner}</h6>;
          }
          case 'code': {
            if (block.language.toLowerCase() === 'mermaid' && renderMermaid) {
              return (
                <div key={idx} data-mermaid-slot="true">
                  {renderMermaid(block.code)}
                </div>
              );
            }
            return (
              <div key={idx} className="gag-code-block" data-code-lang={block.language}>
                <div className="gag-code-block-header">
                  <span>{block.language || 'text'}</span>
                  <button
                    type="button"
                    className="gag-btn gag-btn-sm"
                    onClick={() => {
                      if (typeof navigator !== 'undefined' && navigator.clipboard) {
                        void navigator.clipboard.writeText(block.code);
                      }
                      setCopiedCodeIdx(idx);
                    }}
                  >
                    {copiedCodeIdx === idx ? (
                      <IconCheck size={12} />
                    ) : (
                      <IconCopy size={12} />
                    )}
                    <span>{copiedCodeIdx === idx ? t('Copied') : t('Copy')}</span>
                  </button>
                </div>
                <pre>
                  <code>{block.code}</code>
                </pre>
              </div>
            );
          }
          case 'table':
            return (
              <div key={idx} className="gag-table-wrap">
                <table>
                  <thead>
                    <tr>
                      {block.headers.map((h, hIdx) => (
                        <th key={hIdx}>{renderInline(h)}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {block.rows.map((row, rIdx) => (
                      <tr key={rIdx}>
                        {row.map((cell, cIdx) => (
                          <td key={cIdx}>{renderInline(cell)}</td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            );
          case 'blockquote':
            return (
              <blockquote
                key={idx}
                style={{
                  margin: 0,
                  paddingLeft: '12px',
                  borderLeft: '3px solid var(--gag-line-strong)',
                  color: 'var(--gag-text-2)',
                }}
              >
                {renderInline(block.text)}
              </blockquote>
            );
          case 'list':
            return block.ordered ? (
              <ol key={idx} style={{ margin: 0, paddingLeft: '20px' }}>
                {block.items.map((item, itemIdx) => (
                  <li key={itemIdx}>{renderInline(item)}</li>
                ))}
              </ol>
            ) : (
              <ul key={idx} style={{ margin: 0, paddingLeft: '20px' }}>
                {block.items.map((item, itemIdx) => (
                  <li key={itemIdx}>{renderInline(item)}</li>
                ))}
              </ul>
            );
          case 'paragraph':
            return (
              <p key={idx} style={{ margin: 0 }}>
                {renderInline(block.text)}
              </p>
            );
        }
      })}
    </div>
  );
}
