import { useState, type KeyboardEvent } from 'react';
import type { AskUserRequestPayload } from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconChevronLeft, IconChevronRight } from '../icons.js';

export interface ClarificationAnswer {
  questionId: string;
  selectedOptionIds: string[];
  otherText?: string;
  note?: string;
}

export interface ClarificationWizardCardProps {
  request: AskUserRequestPayload;
  canEdit?: boolean;
  onSubmit: (requestId: string, answers: ClarificationAnswer[]) => void;
}

/**
 * Paginated 1-8 question ClarificationWizardCard consuming `ask_user.request`.
 * Supports single/multi-select, Recommended badges, inline notes, Other text,
 * and keyboard shortcuts (`1-9`, `ArrowLeft`/`ArrowRight`, `Ctrl/Cmd+Enter`)
 * (FUN-124 §4.3.1).
 */
export function ClarificationWizardCard({
  request,
  canEdit = true,
  onSubmit,
}: ClarificationWizardCardProps) {
  const t = useGagT();
  const questions = request.questions.slice(0, 8);
  const [pageIdx, setPageIdx] = useState(0);
  const [answersMap, setAnswersMap] = useState<
    Record<string, { selected: string[]; otherText: string; note: string }>
  >({});

  const current = questions[pageIdx];
  if (!current) {
    return null;
  }

  const currentState = answersMap[current.id] ?? {
    selected: [],
    otherText: '',
    note: '',
  };

  function toggleOption(optionId: string) {
    if (!canEdit || !current) return;
    setAnswersMap((prev) => {
      const entry = prev[current.id] ?? { selected: [], otherText: '', note: '' };
      let nextSelected: string[];
      if (current.multi_select) {
        nextSelected = entry.selected.includes(optionId)
          ? entry.selected.filter((x) => x !== optionId)
          : [...entry.selected, optionId];
      } else {
        nextSelected = [optionId];
      }
      return {
        ...prev,
        [current.id]: { ...entry, selected: nextSelected },
      };
    });
  }

  function updateField(field: 'otherText' | 'note', value: string) {
    if (!canEdit || !current) return;
    setAnswersMap((prev) => {
      const entry = prev[current.id] ?? { selected: [], otherText: '', note: '' };
      return {
        ...prev,
        [current.id]: { ...entry, [field]: value },
      };
    });
  }

  function submitAll() {
    if (!canEdit) return;
    const payload: ClarificationAnswer[] = questions.map((q) => {
      const st = answersMap[q.id];
      return {
        questionId: q.id,
        selectedOptionIds: st?.selected ?? [],
        otherText: st?.otherText || undefined,
        note: st?.note || undefined,
      };
    });
    onSubmit(request.request_id, payload);
  }

  function handleKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
      event.preventDefault();
      submitAll();
      return;
    }
    const targetTag = (event.target as HTMLElement | null)?.tagName?.toUpperCase();
    if (targetTag === 'INPUT' || targetTag === 'TEXTAREA') {
      return;
    }
    if (event.key === 'ArrowLeft' && pageIdx > 0) {
      event.preventDefault();
      setPageIdx((p) => p - 1);
      return;
    }
    if (event.key === 'ArrowRight' && pageIdx < questions.length - 1) {
      event.preventDefault();
      setPageIdx((p) => p + 1);
      return;
    }
    if (/^[1-9]$/.test(event.key)) {
      const idx = Number(event.key) - 1;
      const opt = current?.options[idx];
      if (opt) {
        event.preventDefault();
        toggleOption(opt.id);
      }
    }
  }

  return (
    <section
      className="gag-card"
      tabIndex={0}
      aria-label={request.title ?? t('Clarification required')}
      data-clarification-wizard="true"
      data-request-id={request.request_id}
      onKeyDown={handleKeyDown}
    >
      <div className="gag-card-header">
        <span>{request.title ?? t('Clarification required')}</span>
        <span className="gag-badge gag-tabular">
          {pageIdx + 1} / {questions.length}
        </span>
      </div>

      <div className="gag-card-body">
        <strong>{current.prompt}</strong>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
          {current.options.map((opt, idx) => {
            const selected = currentState.selected.includes(opt.id);
            return (
              <button
                key={opt.id}
                type="button"
                className="gag-btn"
                disabled={!canEdit}
                aria-pressed={selected}
                data-clarification-option={opt.id}
                style={{
                  justifyContent: 'space-between',
                  borderColor: selected ? 'var(--gag-ai-accent)' : undefined,
                  background: selected ? 'var(--gag-ai-accent-soft)' : undefined,
                }}
                onClick={() => toggleOption(opt.id)}
              >
                <span>
                  <kbd className="gag-badge gag-tabular">{idx + 1}</kbd> {opt.label}
                </span>
                {opt.recommended ? (
                  <span className="gag-badge gag-badge-accent">
                    {t('Recommended')}
                  </span>
                ) : null}
              </button>
            );
          })}
        </div>

        {current.allow_other ? (
          <input
            className="gag-input"
            type="text"
            disabled={!canEdit}
            aria-label={t('Other')}
            placeholder={t('Other')}
            value={currentState.otherText}
            onChange={(e) => updateField('otherText', e.target.value)}
          />
        ) : null}

        <input
          className="gag-input"
          type="text"
          disabled={!canEdit}
          aria-label={t('Inline note')}
          placeholder={t('Inline note')}
          value={currentState.note}
          onChange={(e) => updateField('note', e.target.value)}
        />

        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
          }}
        >
          <div style={{ display: 'flex', gap: '6px' }}>
            <button
              type="button"
              className="gag-btn gag-btn-sm"
              disabled={pageIdx <= 0}
              onClick={() => setPageIdx((p) => Math.max(0, p - 1))}
            >
              <IconChevronLeft size={12} />
              <span>{t('Previous')}</span>
            </button>
            <button
              type="button"
              className="gag-btn gag-btn-sm"
              disabled={pageIdx >= questions.length - 1}
              onClick={() => setPageIdx((p) => Math.min(questions.length - 1, p + 1))}
            >
              <span>{t('Next')}</span>
              <IconChevronRight size={12} />
            </button>
          </div>

          <button
            type="button"
            className="gag-btn gag-btn-primary gag-btn-sm"
            disabled={!canEdit}
            data-clarification-submit="true"
            onClick={submitAll}
          >
            {t('Submit answers')}
          </button>
        </div>
      </div>
    </section>
  );
}
