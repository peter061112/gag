import { useEffect, useMemo, useState } from 'react';
import {
  utf8ByteLength,
  validateUrl,
  type EscapeChain,
  type UrlGuardOptions,
  type WorkbenchEscapeLevel,
} from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import {
  IconCheck,
  IconChevronLeft,
  IconChevronRight,
  IconClose,
  IconCopy,
  IconDownload,
  IconFile,
  IconLink,
  IconTerminal,
} from '../icons.js';
import { GagPortal } from '../portal.js';

export const TEXT_PREVIEW_MAX_BYTES = 128 * 1024;
export const COPY_FEEDBACK_MS = 1800;

export type ArtifactBucketKey = 'resources' | 'files' | 'docs' | 'links';
export type ArtifactCardKind = 'resource' | 'file' | 'command' | 'link';
export type RelevanceTier = 'high' | 'medium' | 'reference' | 'evaluating';

export interface ArtifactItem {
  id: string;
  cardKind: ArtifactCardKind;
  bucket?: ArtifactBucketKey;
  title: string;
  url?: string;
  mimeType?: string;
  sizeBytes?: number;
  entityType?: string;
  resourceId?: string;
  status?: 'running' | 'success' | 'warning' | 'failed';
  commandText?: string;
  domain?: string;
  reachable?: boolean;
  probedAt?: string;
  relevanceScore?: number | null;
  evaluating?: boolean;
  textContent?: string;
  imageUrl?: string;
  pdfUrl?: string;
}

export interface DocsBucketPlugin {
  label?: string;
  match?: (item: ArtifactItem) => boolean;
}

export function classifyArtifactBucket(
  item: ArtifactItem,
  docsPlugin?: DocsBucketPlugin,
): ArtifactBucketKey {
  if (item.bucket) {
    return item.bucket;
  }
  if (docsPlugin?.match?.(item)) {
    return 'docs';
  }
  if (item.cardKind === 'resource') return 'resources';
  if (item.cardKind === 'file') return 'files';
  return 'links';
}

export function getRelevanceTier(item: Pick<ArtifactItem, 'relevanceScore' | 'evaluating'>): RelevanceTier {
  if (item.evaluating || item.relevanceScore === undefined || item.relevanceScore === null) {
    return 'evaluating';
  }
  if (item.relevanceScore >= 80) return 'high';
  if (item.relevanceScore >= 50) return 'medium';
  return 'reference';
}

export function formatHumanBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function truncateTextToMaxBytes(
  text: string,
  maxBytes = TEXT_PREVIEW_MAX_BYTES,
): { text: string; truncated: boolean; totalBytes: number } {
  const totalBytes = utf8ByteLength(text);
  if (totalBytes <= maxBytes) {
    return { text, truncated: false, totalBytes };
  }
  let accBytes = 0;
  let end = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    let charBytes = 1;
    let step = 1;
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      charBytes = 4;
      step = 2;
    } else if (code > 0x7ff) {
      charBytes = 3;
    } else if (code > 0x7f) {
      charBytes = 2;
    }
    if (accBytes + charBytes > maxBytes) {
      break;
    }
    accBytes += charBytes;
    end = i + step;
    if (step === 2) i += 1;
  }
  return {
    text: text.slice(0, end),
    truncated: true,
    totalBytes,
  };
}

export interface InlineProducedStripProps {
  items: readonly ArtifactItem[];
  onSelectArtifact?: (item: ArtifactItem) => void;
}

/**
 * Compact per-turn single-line pill strip rendered below assistant messages (FUN-123 §5.1).
 */
export function InlineProducedStrip({
  items,
  onSelectArtifact,
}: InlineProducedStripProps) {
  const t = useGagT();
  if (items.length === 0) {
    return null;
  }

  return (
    <div
      data-inline-produced-strip="true"
      aria-label={t('Produced this turn')}
      style={{
        display: 'flex',
        alignItems: 'center',
        gap: '6px',
        flexWrap: 'wrap',
        marginTop: '8px',
      }}
    >
      <span style={{ fontSize: 'var(--gag-text-xs)', color: 'var(--gag-text-3)' }}>
        {t('Produced this turn')}:
      </span>
      {items.map((item) => (
        <button
          key={item.id}
          type="button"
          className="gag-chip"
          onClick={() => onSelectArtifact?.(item)}
          data-produced-pill={item.id}
        >
          <span>{item.title}</span>
        </button>
      ))}
    </div>
  );
}

export interface ArtifactCardListProps {
  items: readonly ArtifactItem[];
  initialView?: 'category' | 'relevance';
  docsPlugin?: DocsBucketPlugin;
  urlGuardOptions?: UrlGuardOptions;
  onPreviewFile?: (item: ArtifactItem) => void;
  onDownloadFile?: (item: ArtifactItem) => void;
  onCopyCommand?: (command: string, item: ArtifactItem) => void;
}

/**
 * Full-session artifact list supporting 4 category buckets (`resources`, `files`,
 * pluggable `docs`, `links`), 0-100 relevance confidence ranking, 4 card renderers,
 * and 100% `urlGuard` URL allowlist enforcement (FUN-123 §5).
 */
export function ArtifactCardList({
  items,
  initialView = 'category',
  docsPlugin,
  urlGuardOptions,
  onPreviewFile,
  onDownloadFile,
  onCopyCommand,
}: ArtifactCardListProps) {
  const t = useGagT();
  const [view, setView] = useState<'category' | 'relevance'>(initialView);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    if (!copiedId) return;
    const timer = setTimeout(() => setCopiedId(null), COPY_FEEDBACK_MS);
    return () => clearTimeout(timer);
  }, [copiedId]);

  const bucketLabels: Record<ArtifactBucketKey, string> = {
    resources: t('Platform resources'),
    files: t('Artifact files'),
    docs: docsPlugin?.label ?? t('Docs'),
    links: t('Accessible links'),
  };

  const sortedByRelevance = useMemo(() => {
    return [...items].sort((a, b) => {
      const sa = a.relevanceScore ?? -1;
      const sb = b.relevanceScore ?? -1;
      return sb - sa;
    });
  }, [items]);

  function renderCard(item: ArtifactItem) {
    const urlResult = item.url ? validateUrl(item.url, urlGuardOptions) : null;
    const safeHref = urlResult && urlResult.ok ? urlResult.sanitizedUrl : null;
    const blockedUrl = Boolean(item.url && !safeHref);
    const tier = getRelevanceTier(item);

    return (
      <article
        key={item.id}
        className="gag-card"
        data-artifact-id={item.id}
        data-artifact-kind={item.cardKind}
      >
        <div className="gag-card-body" style={{ gap: '6px' }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '6px',
            }}
          >
            <strong style={{ fontSize: 'var(--gag-text-sm)' }}>{item.title}</strong>
            {tier === 'evaluating' ? (
              <span className="gag-badge" data-relevance-tier="evaluating">
                {t('Evaluating')}
              </span>
            ) : (
              <span
                className={
                  tier === 'high'
                    ? 'gag-badge gag-badge-accent gag-tabular'
                    : tier === 'medium'
                      ? 'gag-badge gag-badge-info gag-tabular'
                      : 'gag-badge gag-tabular'
                }
                data-relevance-tier={tier}
              >
                {tier === 'high'
                  ? t('High relevance')
                  : tier === 'medium'
                    ? t('Medium relevance')
                    : t('Reference')}{' '}
                {item.relevanceScore}
              </span>
            )}
          </div>

          {item.cardKind === 'resource' ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
              {item.entityType ? <span className="gag-badge">{item.entityType}</span> : null}
              {item.resourceId ? (
                <code style={{ fontFamily: 'var(--gag-font-mono)', fontSize: '12px' }}>
                  {item.resourceId}
                </code>
              ) : null}
              {item.status ? (
                <span
                  className={
                    item.status === 'failed'
                      ? 'gag-badge gag-badge-danger'
                      : item.status === 'warning'
                        ? 'gag-badge gag-badge-warning'
                        : 'gag-badge gag-badge-success'
                  }
                >
                  {item.status}
                </span>
              ) : null}
            </div>
          ) : null}

          {item.cardKind === 'file' ? (
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '6px',
              }}
            >
              <span className="gag-tabular" style={{ fontSize: 'var(--gag-text-xs)' }}>
                <IconFile size={12} /> {item.mimeType ?? 'file'}
                {item.sizeBytes !== undefined ? ` · ${formatHumanBytes(item.sizeBytes)}` : ''}
              </span>
              <div style={{ display: 'flex', gap: '4px' }}>
                <button
                  type="button"
                  className="gag-btn gag-btn-sm"
                  onClick={() => onPreviewFile?.(item)}
                >
                  {t('Open')}
                </button>
                <button
                  type="button"
                  className="gag-btn gag-btn-sm"
                  aria-label={t('Download')}
                  onClick={() => onDownloadFile?.(item)}
                >
                  <IconDownload size={12} />
                </button>
              </div>
            </div>
          ) : null}

          {item.cardKind === 'command' && item.commandText ? (
            <div className="gag-code-block">
              <div className="gag-code-block-header">
                <span>
                  <IconTerminal size={12} /> shell
                </span>
                <button
                  type="button"
                  className="gag-btn gag-btn-sm"
                  onClick={() => {
                    onCopyCommand?.(item.commandText ?? '', item);
                    if (typeof navigator !== 'undefined' && navigator.clipboard) {
                      void navigator.clipboard.writeText(item.commandText ?? '');
                    }
                    setCopiedId(item.id);
                  }}
                >
                  {copiedId === item.id ? <IconCheck size={12} /> : <IconCopy size={12} />}
                  <span>{copiedId === item.id ? t('Copied') : t('Copy')}</span>
                </button>
              </div>
              <pre>{item.commandText}</pre>
            </div>
          ) : null}

          {item.cardKind === 'link' ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <span
                className={
                  item.reachable === false
                    ? 'gag-dot gag-dot-danger'
                    : 'gag-dot gag-dot-live'
                }
                data-link-reachability={item.reachable === false ? 'unreachable' : 'reachable'}
                title={item.probedAt}
              />
              <span style={{ fontSize: 'var(--gag-text-xs)' }}>
                {item.domain ?? ''} ·{' '}
                {item.reachable === false ? t('Unreachable') : t('Reachable')}
              </span>
            </div>
          ) : null}

          {safeHref ? (
            <a
              href={safeHref}
              target="_blank"
              rel="noopener noreferrer"
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '4px',
                fontSize: 'var(--gag-text-xs)',
                color: 'var(--gag-ai-accent-hover)',
              }}
            >
              <IconLink size={12} />
              <span>{t('Open in new tab')}</span>
            </a>
          ) : null}

          {blockedUrl ? (
            <span
              className="gag-badge gag-badge-danger"
              data-blocked-unsafe-url="true"
            >
              {t('Blocked unsafe link')}
            </span>
          ) : null}
        </div>
      </article>
    );
  }

  return (
    <div data-artifact-card-list="true" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div style={{ display: 'flex', gap: '6px' }} role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={view === 'category'}
          className="gag-chip"
          aria-pressed={view === 'category'}
          onClick={() => setView('category')}
        >
          {t('By category')}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={view === 'relevance'}
          className="gag-chip"
          aria-pressed={view === 'relevance'}
          onClick={() => setView('relevance')}
        >
          {t('By relevance')}
        </button>
      </div>

      <span className="gag-visually-hidden" aria-live="polite">
        {copiedId ? t('Copied') : ''}
      </span>

      {items.length === 0 ? (
        <div className="gag-state-box">{t('No data available')}</div>
      ) : view === 'relevance' ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
          {sortedByRelevance.map(renderCard)}
        </div>
      ) : (
        (['resources', 'files', 'docs', 'links'] as const).map((bucket) => {
          const groupItems = items.filter(
            (item) => classifyArtifactBucket(item, docsPlugin) === bucket,
          );
          if (groupItems.length === 0) return null;
          return (
            <section key={bucket} data-artifact-bucket={bucket}>
              <div
                style={{
                  fontSize: 'var(--gag-text-xs)',
                  fontWeight: 600,
                  color: 'var(--gag-text-3)',
                  marginBottom: '6px',
                }}
              >
                {bucketLabels[bucket]} ({groupItems.length})
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                {groupItems.map(renderCard)}
              </div>
            </section>
          );
        })
      )}
    </div>
  );
}

export interface AttachmentPreviewModalProps {
  open: boolean;
  items: readonly ArtifactItem[];
  activeIndex: number;
  urlGuardOptions?: UrlGuardOptions;
  escapeChain?: EscapeChain<WorkbenchEscapeLevel>;
  onIndexChange?: (index: number) => void;
  onDownload?: (item: ArtifactItem) => void;
  onClose: () => void;
}

/**
 * Unified in-app preview modal supporting image lightbox (zoom/prev/next),
 * 128KB-truncated text/code preview, and sandboxed PDF iframe (FUN-123 §5.2.2).
 */
export function AttachmentPreviewModal({
  open,
  items,
  activeIndex,
  urlGuardOptions,
  escapeChain,
  onIndexChange,
  onDownload,
  onClose,
}: AttachmentPreviewModalProps) {
  const t = useGagT();
  const [zoom, setZoom] = useState<number>(1);
  const current = items[activeIndex];

  useEffect(() => {
    if (!open || !escapeChain) return;
    return escapeChain.register('dialog', () => {
      onClose();
      return true;
    });
  }, [open, escapeChain, onClose]);

  if (!open || !current) {
    return null;
  }

  const isImage = Boolean(
    current.imageUrl || current.mimeType?.toLowerCase().startsWith('image/'),
  );
  const isPdf = Boolean(
    current.pdfUrl || current.mimeType?.toLowerCase() === 'application/pdf',
  );

  const safeImageUrl = current.imageUrl
    ? validateUrl(current.imageUrl, urlGuardOptions)
    : current.url
      ? validateUrl(current.url, urlGuardOptions)
      : null;

  const safePdfUrl = current.pdfUrl
    ? validateUrl(current.pdfUrl, urlGuardOptions)
    : current.url
      ? validateUrl(current.url, urlGuardOptions)
      : null;

  const textPreview =
    current.textContent !== undefined
      ? truncateTextToMaxBytes(current.textContent, TEXT_PREVIEW_MAX_BYTES)
      : null;

  return (
    <GagPortal>
      <div
        className="gag-backdrop"
        data-attachment-preview-modal="true"
        onKeyDown={(e) => {
          if (e.key === 'ArrowLeft' && activeIndex > 0) {
            onIndexChange?.(activeIndex - 1);
          } else if (e.key === 'ArrowRight' && activeIndex < items.length - 1) {
            onIndexChange?.(activeIndex + 1);
          }
        }}
      >
        <div
          className="gag-dialog"
          role="dialog"
          aria-modal="true"
          aria-label={current.title}
        >
          <div className="gag-card-header">
            <span>{current.title}</span>
            <div style={{ display: 'flex', gap: '4px', alignItems: 'center' }}>
              {items.length > 1 ? (
                <>
                  <button
                    type="button"
                    className="gag-btn gag-btn-ghost gag-btn-sm"
                    aria-label={t('Previous')}
                    disabled={activeIndex <= 0}
                    onClick={() => onIndexChange?.(activeIndex - 1)}
                  >
                    <IconChevronLeft size={14} />
                  </button>
                  <button
                    type="button"
                    className="gag-btn gag-btn-ghost gag-btn-sm"
                    aria-label={t('Next')}
                    disabled={activeIndex >= items.length - 1}
                    onClick={() => onIndexChange?.(activeIndex + 1)}
                  >
                    <IconChevronRight size={14} />
                  </button>
                </>
              ) : null}
              <button
                type="button"
                className="gag-btn gag-btn-sm"
                onClick={() => onDownload?.(current)}
              >
                <IconDownload size={12} />
                <span>{t('Download')}</span>
              </button>
              <button
                type="button"
                className="gag-btn gag-btn-ghost gag-btn-icon"
                aria-label={t('Close')}
                onClick={onClose}
              >
                <IconClose size={16} />
              </button>
            </div>
          </div>

          <div className="gag-card-body" style={{ overflowY: 'auto' }}>
            {isImage ? (
              <div data-preview-kind="image">
                <div style={{ display: 'flex', gap: '6px', marginBottom: '8px' }}>
                  <button
                    type="button"
                    className="gag-btn gag-btn-sm"
                    onClick={() => setZoom((z) => Math.min(3, Number((z + 0.25).toFixed(2))))}
                  >
                    {t('Zoom in')}
                  </button>
                  <button
                    type="button"
                    className="gag-btn gag-btn-sm"
                    onClick={() => setZoom((z) => Math.max(0.5, Number((z - 0.25).toFixed(2))))}
                  >
                    {t('Zoom out')}
                  </button>
                  <button
                    type="button"
                    className="gag-btn gag-btn-sm"
                    onClick={() => setZoom(1)}
                  >
                    {t('Fit screen')}
                  </button>
                </div>
                {safeImageUrl && safeImageUrl.ok ? (
                  <img
                    src={safeImageUrl.sanitizedUrl}
                    alt={current.title}
                    style={{
                      maxWidth: '100%',
                      transform: `scale(${zoom})`,
                      transformOrigin: 'top left',
                    }}
                  />
                ) : (
                  <span className="gag-badge gag-badge-danger">
                    {t('Blocked unsafe link')}
                  </span>
                )}
              </div>
            ) : isPdf ? (
              <div data-preview-kind="pdf">
                {safePdfUrl && safePdfUrl.ok ? (
                  <iframe
                    title={current.title}
                    src={safePdfUrl.sanitizedUrl}
                    sandbox=""
                    style={{ width: '100%', height: '420px', border: '1px solid var(--gag-line-divider)' }}
                  />
                ) : (
                  <span className="gag-badge gag-badge-danger">
                    {t('Blocked unsafe link')}
                  </span>
                )}
              </div>
            ) : textPreview ? (
              <div data-preview-kind="text" data-truncated={textPreview.truncated ? 'true' : 'false'}>
                {textPreview.truncated ? (
                  <div className="gag-banner gag-banner-warning" style={{ marginBottom: '8px' }}>
                    <span>{t('Preview truncated at 128KB')}</span>
                    <button
                      type="button"
                      className="gag-btn gag-btn-sm"
                      onClick={() => onDownload?.(current)}
                    >
                      {t('Download')}
                    </button>
                  </div>
                ) : null}
                <div className="gag-code-block">
                  <pre>{textPreview.text}</pre>
                </div>
              </div>
            ) : (
              <div className="gag-state-box">{t('No data available')}</div>
            )}
          </div>
        </div>
      </div>
    </GagPortal>
  );
}
