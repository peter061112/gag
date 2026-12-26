import { useState } from 'react';
import type { DraftHandoffStore, DraftHandoffTicket } from '@gag/ui-core';
import { useGagT } from '../i18n.js';

export interface ContextChipItem {
  id: string;
  kind: 'Service' | 'Ticket' | 'App' | (string & {});
  label: string;
  summary?: string;
}

export interface ContextHandoffSlotProps {
  chips: readonly ContextChipItem[];
  activeChipId?: string | null;
  unsentDraft?: string;
  draftStore?: DraftHandoffStore;
  handoffOwner?: string;
  sessionSummary?: string;
  artifactRefs?: readonly string[];
  onSwitchContext?: (chip: ContextChipItem, mode: 'carry-draft' | 'clear-draft') => void;
  onConvertToTicket?: (payload: {
    activeChip: ContextChipItem | null;
    summary: string;
    artifactRefs: readonly string[];
    draftTicket?: DraftHandoffTicket;
  }) => void;
}

/**
 * Pluggable context chips (`Service`/`Ticket`/`App`), non-blocking draft-conflict
 * confirmation bar when switching context with an unsent draft, and "Convert to
 * Ticket" handoff button backed by in-memory `draftHandoff` (FUN-123 §3.3.5).
 */
export function ContextHandoffSlot({
  chips,
  activeChipId = null,
  unsentDraft = '',
  draftStore,
  handoffOwner = 'default',
  sessionSummary = '',
  artifactRefs = [],
  onSwitchContext,
  onConvertToTicket,
}: ContextHandoffSlotProps) {
  const t = useGagT();
  const [pendingChip, setPendingChip] = useState<ContextChipItem | null>(null);
  const activeChip = chips.find((c) => c.id === activeChipId) ?? null;

  function handleChipClick(chip: ContextChipItem) {
    if (chip.id === activeChipId) {
      return;
    }
    if (unsentDraft.trim().length > 0) {
      setPendingChip(chip);
      return;
    }
    onSwitchContext?.(chip, 'clear-draft');
  }

  function handleConvertToTicket() {
    if (!onConvertToTicket) return;
    let draftTicket: DraftHandoffTicket | undefined;
    if (draftStore && unsentDraft.trim().length > 0) {
      draftTicket = draftStore.put({
        owner: handoffOwner,
        text: unsentDraft,
        context: {
          activeChipId: activeChip?.id,
          activeChipKind: activeChip?.kind,
          artifactRefs,
        },
      });
    }
    onConvertToTicket({
      activeChip,
      summary: sessionSummary,
      artifactRefs,
      draftTicket,
    });
  }

  return (
    <div data-context-handoff-slot="true" style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
        {chips.map((chip) => (
          <button
            key={chip.id}
            type="button"
            className="gag-chip"
            title={chip.summary}
            aria-pressed={chip.id === activeChipId}
            data-context-chip={chip.id}
            onClick={() => handleChipClick(chip)}
          >
            <strong>{chip.kind}</strong>
            <span>{chip.label}</span>
          </button>
        ))}

        {onConvertToTicket ? (
          <button
            type="button"
            className="gag-btn gag-btn-sm"
            data-convert-to-ticket="true"
            onClick={handleConvertToTicket}
          >
            {t('Convert to ticket')}
          </button>
        ) : null}
      </div>

      {pendingChip ? (
        <div
          className="gag-banner gag-banner-warning"
          role="alert"
          data-context-draft-conflict="true"
        >
          <span>
            {t('Switch context draft conflict')} ({pendingChip.label})
          </span>
          <div style={{ display: 'flex', gap: '6px' }}>
            <button
              type="button"
              className="gag-btn gag-btn-primary gag-btn-sm"
              onClick={() => {
                onSwitchContext?.(pendingChip, 'carry-draft');
                setPendingChip(null);
              }}
            >
              {t('Carry draft and switch')}
            </button>
            <button
              type="button"
              className="gag-btn gag-btn-sm"
              onClick={() => {
                onSwitchContext?.(pendingChip, 'clear-draft');
                setPendingChip(null);
              }}
            >
              {t('Clear draft and switch')}
            </button>
            <button
              type="button"
              className="gag-btn gag-btn-ghost gag-btn-sm"
              onClick={() => setPendingChip(null)}
            >
              {t('Cancel')}
            </button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
