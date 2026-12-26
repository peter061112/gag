import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type ClipboardEvent,
  type DragEvent,
  type KeyboardEvent,
} from 'react';
import type {
  CompactionState,
  EffortLevel,
  EffortSelection,
  EscapeChain,
  UsageUpdatePayload,
  WorkbenchEscapeLevel,
} from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import {
  IconAttach,
  IconChevronDown,
  IconMic,
  IconPlus,
  IconSend,
  IconShield,
  IconStop,
} from '../icons.js';
import { GagPortal } from '../portal.js';
import {
  validateAttachmentBatch,
  type AttachmentCandidate,
  type AttachmentLimits,
  type AttachmentRejection,
  type ValidatedAttachment,
} from './attachments.js';
import { EffortSelector } from './EffortSelector.js';
import { McpConnectDialog, type McpServerStatus } from './McpConnectDialog.js';
import { SkillPicker, type SkillCatalogItem } from './SkillPicker.js';
import { UsageRing } from './UsageRing.js';

export type ComposerMode = 'welcome' | 'collapsed' | 'expanded' | 'live-steer';
export type VoiceMode = 'raw' | 'corrected' | 'polished';

export interface SlashCommandItem {
  name: string;
  description: string;
}

export interface StarterCardItem {
  id: string;
  title: string;
  prompt: string;
  category?: string;
  kind?: 'faq' | 'template';
}

export interface VoiceTranscriptBundle {
  raw: string;
  corrected?: string;
  polished?: string;
}

export const STOP_RESEND_MAX_WAIT_MS = 1500;
export const VOICE_SILENCE_FINISH_MS = 3000;
export const IDLE_SUGGEST_DELAY_MS = 1000;

/**
 * Inserts voice transcript at the active cursor selection range without
 * overwriting surrounding draft text (FUN-124 §2.3.7).
 */
export function spliceVoiceTranscriptAtCursor(
  draft: string,
  selectionStart: number,
  selectionEnd: number,
  transcript: string,
): { nextDraft: string; nextCursor: number } {
  const start = Math.max(0, Math.min(draft.length, selectionStart));
  const end = Math.max(start, Math.min(draft.length, selectionEnd));
  const nextDraft = `${draft.slice(0, start)}${transcript}${draft.slice(end)}`;
  return {
    nextDraft,
    nextCursor: start + transcript.length,
  };
}

export interface StopResendGuard {
  beginStop(leasePromise: Promise<void>): void;
  awaitStopBeforeResend(): Promise<'settled' | 'timed_out' | 'idle'>;
  isStopPending(): boolean;
}

/**
 * Coordinates Stop-then-Resend lease release with a strict 1500ms ceiling so
 * immediate resend never collides with HTTP 429 (FUN-124 §2.3.4).
 */
export function createStopResendGuard(
  maxWaitMs = STOP_RESEND_MAX_WAIT_MS,
): StopResendGuard {
  let pending: Promise<void> | null = null;

  return {
    beginStop(leasePromise: Promise<void>): void {
      pending = leasePromise.finally(() => {
        pending = null;
      });
    },
    async awaitStopBeforeResend(): Promise<'settled' | 'timed_out' | 'idle'> {
      if (!pending) {
        return 'idle';
      }
      let timeoutHandle: ReturnType<typeof setTimeout> | null = null;
      const result = await Promise.race<'settled' | 'timed_out'>([
        pending.then(() => 'settled'),
        new Promise<'timed_out'>((resolve) => {
          timeoutHandle = setTimeout(() => resolve('timed_out'), maxWaitMs);
        }),
      ]);
      if (timeoutHandle) {
        clearTimeout(timeoutHandle);
      }
      return result;
    },
    isStopPending(): boolean {
      return pending !== null;
    },
  };
}

export interface SendMessagePayload {
  text: string;
  attachments: ValidatedAttachment[];
  effort: EffortSelection;
  skillIds: string[];
  codeSync: boolean;
}

export type SteerSubmitResult = 'accepted' | 'no_active_run';

export interface AgentComposerProps {
  mode: ComposerMode;
  onModeChange?: (mode: ComposerMode) => void;
  value?: string;
  defaultValue?: string;
  onChange?: (value: string) => void;
  canEdit?: boolean;
  isStreaming?: boolean;
  awaitingFirstToken?: boolean;
  ttftEtaSeconds?: number;
  usage?: UsageUpdatePayload | null;
  compaction?: CompactionState;
  attachmentLimits?: Partial<AttachmentLimits>;
  slashCommands?: readonly SlashCommandItem[];
  starterCards?: readonly StarterCardItem[];
  suggestedFollowups?: readonly string[];
  effort?: EffortSelection;
  supportedEfforts?: readonly EffortLevel[];
  onEffortChange?: (next: EffortSelection) => void;
  skillCatalog?: readonly SkillCatalogItem[];
  selectedSkillIds?: readonly string[];
  onSelectedSkillIdsChange?: (ids: string[]) => void;
  mcpServers?: readonly McpServerStatus[];
  mcpConfigSnippet?: string;
  onRotateMcpKey?: () => Promise<string> | string;
  onRevokeMcpKey?: () => Promise<void> | void;
  enableCodeSyncToggle?: boolean;
  defaultCodeSync?: boolean;
  enableVoiceInput?: boolean;
  voiceTranscript?: VoiceTranscriptBundle | null;
  escapeChain?: EscapeChain<WorkbenchEscapeLevel>;
  stopResendGuard?: StopResendGuard;
  onSend: (payload: SendMessagePayload) => void | Promise<void>;
  onSendSteer?: (text: string) => Promise<SteerSubmitResult> | SteerSubmitResult;
  onStop?: () => Promise<void> | void;
  onTriggerCompact?: (command: string, focus: string) => void | Promise<void>;
  onSelectTemplate?: (card: StarterCardItem) => void;
  onExpandedChange?: (expanded: boolean) => void;
  onQuietChange?: (quiet: boolean) => void;
}

/**
 * 4-state collapsible AgentComposer (`welcome` / `collapsed` / `expanded` / `live-steer`)
 * covering FUN-124 §2 completely.
 */
export function AgentComposer({
  mode,
  onModeChange,
  value: controlledValue,
  defaultValue = '',
  onChange,
  canEdit = true,
  isStreaming = false,
  awaitingFirstToken = false,
  ttftEtaSeconds,
  usage = null,
  compaction,
  attachmentLimits,
  slashCommands = [
    { name: '/compact', description: '压缩会话上下文' },
    { name: '/clear', description: '清空当前草稿' },
    { name: '/model', description: '切换模型' },
  ],
  starterCards = [],
  suggestedFollowups = [],
  effort = { effort: 'medium', ultraConcurrent: false },
  supportedEfforts,
  onEffortChange,
  skillCatalog = [],
  selectedSkillIds = [],
  onSelectedSkillIdsChange,
  mcpServers = [],
  mcpConfigSnippet = '{}',
  onRotateMcpKey,
  onRevokeMcpKey,
  enableCodeSyncToggle = true,
  defaultCodeSync = false,
  enableVoiceInput = true,
  voiceTranscript = null,
  escapeChain,
  stopResendGuard: externalGuard,
  onSend,
  onSendSteer,
  onStop,
  onTriggerCompact,
  onSelectTemplate,
  onExpandedChange,
}: AgentComposerProps) {
  const t = useGagT();
  const [internalValue, setInternalValue] = useState(defaultValue);
  const draft = controlledValue !== undefined ? controlledValue : internalValue;

  const [attachments, setAttachments] = useState<ValidatedAttachment[]>([]);
  const [attachmentErrors, setAttachmentErrors] = useState<AttachmentRejection[]>([]);
  const [dropVeilOpen, setDropVeilOpen] = useState(false);

  // Code sync strictly defaults OFF per FUN-124 §2.2.4
  const [codeSync, setCodeSync] = useState<boolean>(Boolean(defaultCodeSync));
  const [mcpDialogOpen, setMcpDialogOpen] = useState(false);
  const [faqFilter, setFaqFilter] = useState('');

  // Idle suggested followups (1s idle delay)
  const [focused, setFocused] = useState(false);
  const [suggestOpen, setSuggestOpen] = useState(false);

  // 3-state cursor-insert voice input
  const [recording, setRecording] = useState(false);
  const [voiceMode, setVoiceMode] = useState<VoiceMode>('corrected');
  const [voiceInsertedRange, setVoiceInsertedRange] = useState<{
    start: number;
    end: number;
    bundle: VoiceTranscriptBundle;
  } | null>(null);

  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const guardRef = useRef<StopResendGuard>(
    externalGuard ?? createStopResendGuard(STOP_RESEND_MAX_WAIT_MS),
  );

  function setDraft(next: string) {
    if (controlledValue === undefined) {
      setInternalValue(next);
    }
    onChange?.(next);
  }

  useEffect(() => {
    onExpandedChange?.(mode === 'expanded' || mode === 'welcome');
  }, [mode, onExpandedChange]);

  // 1s idle suggested follow-ups menu
  useEffect(() => {
    if (!focused || draft.trim().length > 0 || suggestedFollowups.length === 0) {
      setSuggestOpen(false);
      return;
    }
    const timer = setTimeout(() => setSuggestOpen(true), IDLE_SUGGEST_DELAY_MS);
    return () => clearTimeout(timer);
  }, [focused, draft, suggestedFollowups.length]);

  // 3s silence auto-finish for voice recording
  useEffect(() => {
    if (!recording) return;
    const timer = setTimeout(() => {
      setRecording(false);
      if (voiceTranscript) {
        insertVoiceBundle(voiceTranscript, voiceMode);
      }
    }, VOICE_SILENCE_FINISH_MS);
    return () => clearTimeout(timer);
  }, [recording, voiceTranscript, voiceMode]);

  const slashOpen = draft.startsWith('/') && !draft.includes('\n');
  const matchedSlashCommands = useMemo(() => {
    if (!slashOpen) return [];
    const q = draft.toLowerCase();
    return slashCommands.filter((c) => c.name.toLowerCase().startsWith(q));
  }, [slashOpen, draft, slashCommands]);

  useEffect(() => {
    if (!escapeChain) return;
    if (slashOpen || suggestOpen) {
      return escapeChain.register('menu', () => {
        setSuggestOpen(false);
        return true;
      });
    }
    if (isStreaming && onStop) {
      return escapeChain.register('stop', () => {
        triggerStop();
        return true;
      });
    }
    return undefined;
  }, [escapeChain, slashOpen, suggestOpen, isStreaming]);

  function insertVoiceBundle(bundle: VoiceTranscriptBundle, activeMode: VoiceMode) {
    const chosen =
      activeMode === 'polished' && bundle.polished
        ? bundle.polished
        : activeMode === 'corrected' && bundle.corrected
          ? bundle.corrected
          : bundle.raw;
    const el = textareaRef.current;
    const start = el ? el.selectionStart : draft.length;
    const end = el ? el.selectionEnd : draft.length;
    const spliced = spliceVoiceTranscriptAtCursor(draft, start, end, chosen);
    setDraft(spliced.nextDraft);
    setVoiceInsertedRange({
      start,
      end: spliced.nextCursor,
      bundle,
    });
  }

  function switchVoiceMode(nextMode: VoiceMode) {
    setVoiceMode(nextMode);
    if (!voiceInsertedRange) return;
    const replacement =
      nextMode === 'polished' && voiceInsertedRange.bundle.polished
        ? voiceInsertedRange.bundle.polished
        : nextMode === 'corrected' && voiceInsertedRange.bundle.corrected
          ? voiceInsertedRange.bundle.corrected
          : voiceInsertedRange.bundle.raw;
    const spliced = spliceVoiceTranscriptAtCursor(
      draft,
      voiceInsertedRange.start,
      voiceInsertedRange.end,
      replacement,
    );
    setDraft(spliced.nextDraft);
    setVoiceInsertedRange({
      ...voiceInsertedRange,
      end: spliced.nextCursor,
    });
  }

  function triggerStop() {
    if (!onStop) return;
    const res = onStop();
    const leasePromise = Promise.resolve(res);
    guardRef.current.beginStop(leasePromise);
  }

  async function handleSubmit() {
    if (!canEdit) return;
    const trimmed = draft.trim();
    if (!trimmed && attachments.length === 0) {
      return;
    }

    if (mode === 'live-steer' && onSendSteer) {
      const steerOutcome = await onSendSteer(trimmed);
      if (steerOutcome === 'accepted') {
        setDraft('');
        return;
      }
      // Graceful fallback when the active run ended right before steer (`no_active_run`)
    }

    await guardRef.current.awaitStopBeforeResend();
    await onSend({
      text: trimmed,
      attachments,
      effort,
      skillIds: [...selectedSkillIds],
      codeSync,
    });
    setDraft('');
    setAttachments([]);
    setAttachmentErrors([]);
  }

  function handleKeyDown(event: KeyboardEvent<HTMLTextAreaElement | HTMLInputElement>) {
    // Strictly prevent premature submit during CJK IME composition
    if (event.nativeEvent.isComposing || event.keyCode === 229) {
      return;
    }
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      void handleSubmit();
    }
  }

  async function ingestBrowserFiles(files: FileList | File[]) {
    const list = Array.from(files);
    const candidates: AttachmentCandidate[] = await Promise.all(
      list.map(async (f) => {
        const slice = f.slice(0, 512);
        const buf = await slice.arrayBuffer();
        return {
          name: f.name || 'pasted-file',
          claimedMime: f.type || undefined,
          sizeBytes: f.size,
          headerBytes: new Uint8Array(buf),
        };
      }),
    );
    const res = validateAttachmentBatch(candidates, attachments, attachmentLimits);
    if (res.accepted.length > 0) {
      setAttachments((prev) => [...prev, ...res.accepted]);
    }
    setAttachmentErrors(res.rejections);
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setDropVeilOpen(false);
    if (!canEdit) return;
    if (event.dataTransfer.files && event.dataTransfer.files.length > 0) {
      void ingestBrowserFiles(event.dataTransfer.files);
    }
  }

  function handlePaste(event: ClipboardEvent<HTMLTextAreaElement>) {
    if (!canEdit) return;
    if (event.clipboardData.files && event.clipboardData.files.length > 0) {
      event.preventDefault();
      void ingestBrowserFiles(event.clipboardData.files);
    }
  }

  const filteredStarterCards = starterCards.filter((card) => {
    const q = faqFilter.trim().toLowerCase();
    if (!q) return true;
    return (
      card.title.toLowerCase().includes(q) ||
      card.prompt.toLowerCase().includes(q) ||
      (card.category ?? '').toLowerCase().includes(q)
    );
  });

  // 1) Collapsed compact pill (44-48px), always preserving <UsageRing> and Stop
  if (mode === 'collapsed') {
    return (
      <div
        className="gag-composer-box gag-composer-collapsed"
        data-composer-mode="collapsed"
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flex: 1 }}>
          <button
            type="button"
            className="gag-btn gag-btn-ghost gag-btn-icon"
            aria-label={t('Expand composer')}
            disabled={!canEdit}
            onClick={() => onModeChange?.('expanded')}
          >
            <IconPlus size={16} />
          </button>
          <button
            type="button"
            className="gag-btn gag-btn-ghost"
            style={{ flex: 1, justifyContent: 'flex-start', color: 'var(--gag-text-3)' }}
            disabled={!canEdit}
            onClick={() => onModeChange?.('expanded')}
          >
            {t('Ask anything...')}
          </button>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
          {usage ? (
            <UsageRing
              usage={usage}
              compaction={compaction}
              canEdit={canEdit}
              escapeChain={escapeChain}
              onTriggerCompact={onTriggerCompact}
            />
          ) : null}
          {isStreaming && onStop ? (
            <button
              type="button"
              className="gag-btn gag-btn-danger gag-btn-sm"
              aria-label={t('Stop')}
              onClick={triggerStop}
            >
              <IconStop size={12} />
              <span>{t('Stop')}</span>
            </button>
          ) : null}
        </div>
      </div>
    );
  }

  // 2) Live-Steer 48px capsule during streaming
  if (mode === 'live-steer') {
    return (
      <div className="gag-composer-box gag-composer-steer" data-composer-mode="live-steer">
        {awaitingFirstToken ? (
          <span className="gag-badge gag-badge-info gag-tabular" data-ttft-eta="true">
            {t('Estimating first token')}
            {ttftEtaSeconds !== undefined ? ` ~${ttftEtaSeconds}s` : ''}
          </span>
        ) : null}
        <input
          className="gag-input"
          style={{ border: 'none', flex: 1 }}
          type="text"
          disabled={!canEdit}
          aria-label={t('Send live steer...')}
          placeholder={t('Send live steer...')}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={handleKeyDown}
        />
        {usage ? (
          <UsageRing
            usage={usage}
            compaction={compaction}
            canEdit={canEdit}
            escapeChain={escapeChain}
            onTriggerCompact={onTriggerCompact}
          />
        ) : null}
        <button
          type="button"
          className="gag-btn gag-btn-primary gag-btn-sm"
          disabled={!canEdit || draft.trim().length === 0}
          onClick={() => void handleSubmit()}
        >
          <IconSend size={12} />
          <span>{t('Send')}</span>
        </button>
        {onStop ? (
          <button
            type="button"
            className="gag-btn gag-btn-danger gag-btn-sm"
            aria-label={t('Stop')}
            onClick={triggerStop}
          >
            <IconStop size={12} />
            <span>{t('Stop')}</span>
          </button>
        ) : null}
      </div>
    );
  }

  // 3) Welcome & Expanded states
  return (
    <div
      data-composer-mode={mode}
      style={{ position: 'relative' }}
      onDragEnter={(e) => {
        e.preventDefault();
        if (canEdit) setDropVeilOpen(true);
      }}
      onDragOver={(e) => e.preventDefault()}
      onDragLeave={() => setDropVeilOpen(false)}
      onDrop={handleDrop}
    >
      {/* Welcome FAQ & Template catalog */}
      {mode === 'welcome' && starterCards.length > 0 ? (
        <section
          className="gag-card"
          style={{ marginBottom: '12px' }}
          aria-label={t('FAQ and templates')}
          data-welcome-catalog="true"
        >
          <div className="gag-card-header">
            <span>{t('FAQ and templates')}</span>
            <input
              className="gag-input"
              style={{ width: '200px', minHeight: '24px' }}
              type="search"
              aria-label={t('FAQ and templates')}
              value={faqFilter}
              onChange={(e) => setFaqFilter(e.target.value)}
            />
          </div>
          <div
            className="gag-card-body"
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fill, minmax(180px, 1fr))',
              gap: '8px',
            }}
          >
            {filteredStarterCards.map((card) => (
              <button
                key={card.id}
                type="button"
                className="gag-btn"
                style={{ justifyContent: 'flex-start', textAlign: 'left', height: 'auto', padding: '8px' }}
                disabled={!canEdit}
                data-starter-card={card.id}
                onClick={() => {
                  if (card.kind === 'template') {
                    onSelectTemplate?.(card);
                  } else {
                    setDraft(card.prompt);
                  }
                }}
              >
                <span>{card.title}</span>
              </button>
            ))}
          </div>
        </section>
      ) : null}

      {/* First-token ETA badge */}
      {awaitingFirstToken ? (
        <div style={{ marginBottom: '6px' }}>
          <span className="gag-badge gag-badge-info gag-tabular" data-ttft-eta="true">
            {t('Estimating first token')}
            {ttftEtaSeconds !== undefined ? ` ~${ttftEtaSeconds}s` : ''}
          </span>
        </div>
      ) : null}

      {/* Attachment rejection alerts */}
      {attachmentErrors.length > 0 ? (
        <div
          className="gag-banner gag-banner-danger"
          role="alert"
          style={{ marginBottom: '8px', borderRadius: 'var(--gag-radius-sm)' }}
          data-attachment-errors="true"
        >
          <span>{attachmentErrors.map((e) => e.message).join('；')}</span>
        </div>
      ) : null}

      <div className="gag-composer-box">
        {/* Attached files pills */}
        {attachments.length > 0 ? (
          <div
            style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', padding: '8px 12px 0' }}
            data-attachment-list="true"
          >
            {attachments.map((att) => (
              <span key={att.id} className="gag-chip">
                <span>{att.name}</span>
                <button
                  type="button"
                  className="gag-btn gag-btn-ghost gag-btn-sm"
                  aria-label={`${t('Close')} ${att.name}`}
                  onClick={() =>
                    setAttachments((prev) => prev.filter((item) => item.id !== att.id))
                  }
                >
                  ×
                </button>
              </span>
            ))}
          </div>
        ) : null}

        <textarea
          ref={textareaRef}
          className="gag-composer-textarea"
          disabled={!canEdit}
          aria-label={t('Type a message...')}
          placeholder={
            canEdit ? t('Type a message...') : t('Read-only permission notice')
          }
          value={draft}
          onFocus={() => setFocused(true)}
          onBlur={() => setFocused(false)}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={handleKeyDown}
          onPaste={handlePaste}
        />

        {/* Voice 3-mode switcher & undo bar */}
        {voiceInsertedRange ? (
          <div
            className="gag-banner"
            data-voice-controls="true"
            style={{ borderTop: '1px solid var(--gag-line-subtle)', borderBottom: 'none' }}
          >
            <div style={{ display: 'flex', gap: '4px' }}>
              {(['raw', 'corrected', 'polished'] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  className="gag-chip"
                  aria-pressed={voiceMode === m}
                  onClick={() => switchVoiceMode(m)}
                >
                  {m === 'raw'
                    ? t('Raw transcript')
                    : m === 'corrected'
                      ? t('Corrected transcript')
                      : t('Polished transcript')}
                </button>
              ))}
            </div>
            {voiceMode !== 'raw' ? (
              <button
                type="button"
                className="gag-btn gag-btn-sm"
                onClick={() => switchVoiceMode('raw')}
                data-voice-undo="true"
              >
                {t('Undo voice correction')}
              </button>
            ) : null}
          </div>
        ) : null}

        <div className="gag-composer-toolbar">
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
            {mode === 'expanded' && draft.length === 0 ? (
              <button
                type="button"
                className="gag-btn gag-btn-ghost gag-btn-icon"
                aria-label={t('Collapse composer')}
                onClick={() => onModeChange?.('collapsed')}
              >
                <IconChevronDown size={16} />
              </button>
            ) : null}

            <label className="gag-btn gag-btn-sm">
              <IconAttach size={14} />
              <span className="gag-sr-only">{t('Attach files')}</span>
              <input
                type="file"
                multiple
                aria-label={t('Attach files')}
                disabled={!canEdit}
                style={{ display: 'none' }}
                onChange={(e) => {
                  if (e.target.files) {
                    void ingestBrowserFiles(e.target.files);
                  }
                }}
              />
            </label>

            {onEffortChange ? (
              <EffortSelector
                value={effort}
                supportedEfforts={supportedEfforts}
                disabled={!canEdit}
                onChange={onEffortChange}
              />
            ) : null}

            {skillCatalog.length > 0 && onSelectedSkillIdsChange ? (
              <SkillPicker
                catalog={skillCatalog}
                selectedIds={selectedSkillIds}
                disabled={!canEdit}
                escapeChain={escapeChain}
                onChange={onSelectedSkillIdsChange}
              />
            ) : null}

            {mcpServers.length > 0 ? (
              <button
                type="button"
                className="gag-btn gag-btn-sm"
                data-open-mcp-dialog="true"
                onClick={() => setMcpDialogOpen(true)}
              >
                <IconShield size={12} />
                <span>MCP ({mcpServers.length})</span>
              </button>
            ) : null}

            {enableCodeSyncToggle ? (
              <button
                type="button"
                className="gag-chip"
                disabled={!canEdit}
                aria-pressed={codeSync}
                data-code-sync-toggle="true"
                onClick={() => setCodeSync((prev) => !prev)}
              >
                {t('Code sync')}: {codeSync ? 'ON' : 'OFF'}
              </button>
            ) : null}

            {enableVoiceInput ? (
              <button
                type="button"
                className="gag-btn gag-btn-sm"
                disabled={!canEdit}
                aria-pressed={recording}
                aria-label={recording ? t('Stop recording') : t('Voice input')}
                data-voice-trigger="true"
                onClick={() => {
                  if (recording) {
                    setRecording(false);
                    if (voiceTranscript) {
                      insertVoiceBundle(voiceTranscript, voiceMode);
                    }
                  } else {
                    setRecording(true);
                  }
                }}
              >
                <IconMic size={14} />
                {recording ? <span className="gag-dot gag-dot-danger" /> : null}
              </button>
            ) : null}
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
            {usage ? (
              <UsageRing
                usage={usage}
                compaction={compaction}
                canEdit={canEdit}
                escapeChain={escapeChain}
                onTriggerCompact={onTriggerCompact}
              />
            ) : null}
            <button
              type="button"
              className="gag-btn gag-btn-primary gag-btn-sm"
              disabled={!canEdit || (draft.trim().length === 0 && attachments.length === 0)}
              data-composer-send="true"
              onClick={() => void handleSubmit()}
            >
              <IconSend size={14} />
              <span>{t('Send')}</span>
            </button>
          </div>
        </div>
      </div>

      {/* Drop Veil */}
      {dropVeilOpen ? (
        <div className="gag-drop-veil" data-drop-veil="true">
          <strong>{t('Drop files here')}</strong>
        </div>
      ) : null}

      {/* SlashCommandMenu inside single Portal root */}
      {slashOpen && matchedSlashCommands.length > 0 ? (
        <GagPortal>
          <div
            className="gag-popover"
            role="listbox"
            aria-label={t('Slash commands')}
            data-slash-command-menu="true"
          >
            {matchedSlashCommands.map((cmd) => (
              <button
                key={cmd.name}
                type="button"
                role="option"
                aria-selected={false}
                className="gag-btn gag-btn-ghost"
                style={{ width: '100%', justifyContent: 'space-between' }}
                onClick={() => setDraft(`${cmd.name} `)}
              >
                <strong>{cmd.name}</strong>
                <span style={{ color: 'var(--gag-text-3)' }}>{cmd.description}</span>
              </button>
            ))}
          </div>
        </GagPortal>
      ) : null}

      {/* Idle 1s QuestionSuggestMenu inside single Portal root */}
      {suggestOpen && suggestedFollowups.length > 0 ? (
        <GagPortal>
          <div
            className="gag-popover"
            role="listbox"
            aria-label={t('Suggested follow-ups')}
            data-question-suggest-menu="true"
          >
            {suggestedFollowups.map((item, idx) => (
              <button
                key={idx}
                type="button"
                role="option"
                aria-selected={false}
                className="gag-btn gag-btn-ghost"
                style={{ width: '100%', justifyContent: 'flex-start' }}
                onClick={() => {
                  setDraft(item);
                  setSuggestOpen(false);
                }}
              >
                {item}
              </button>
            ))}
          </div>
        </GagPortal>
      ) : null}

      <McpConnectDialog
        open={mcpDialogOpen}
        servers={mcpServers}
        clientConfigSnippet={mcpConfigSnippet}
        canEdit={canEdit}
        escapeChain={escapeChain}
        onRotateKey={onRotateMcpKey}
        onRevokeKey={onRevokeMcpKey}
        onClose={() => setMcpDialogOpen(false)}
      />
    </div>
  );
}
