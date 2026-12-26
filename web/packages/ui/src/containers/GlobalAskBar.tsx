import { useState, type FormEvent, type KeyboardEvent, type ReactNode } from 'react';
import type { DraftHandoffStore, DraftHandoffTicket } from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconSearch, IconSend } from '../icons.js';
import { GagPortal } from '../portal.js';

export interface GlobalAskSuggestion {
  id: string;
  label: string;
  prompt: string;
}

export interface GlobalAskBarProps {
  placeholder?: string;
  defaultValue?: string;
  suggestions?: readonly GlobalAskSuggestion[];
  inlineResult?: ReactNode;
  draftStore?: DraftHandoffStore;
  handoffOwner?: string;
  context?: Readonly<Record<string, unknown>>;
  onSubmit?: (prompt: string) => void;
  onHandoffToWorkbench?: (ticket: DraftHandoffTicket) => void;
}

/**
 * Top or floating global ask/search entry bar with inline expansion and
 * in-memory `draftHandoff` transfer into <AgentWorkbench /> (FUN-122 §2.1.3).
 */
export function GlobalAskBar({
  placeholder,
  defaultValue = '',
  suggestions = [],
  inlineResult,
  draftStore,
  handoffOwner = 'default',
  context,
  onSubmit,
  onHandoffToWorkbench,
}: GlobalAskBarProps) {
  const t = useGagT();
  const [value, setValue] = useState(defaultValue);
  const [openSuggestions, setOpenSuggestions] = useState(false);

  const filteredSuggestions = suggestions.filter((item) =>
    value.trim().length === 0
      ? true
      : item.label.toLowerCase().includes(value.trim().toLowerCase()) ||
        item.prompt.toLowerCase().includes(value.trim().toLowerCase()),
  );

  function submitPrompt(text: string) {
    const trimmed = text.trim();
    if (!trimmed) {
      return;
    }
    setOpenSuggestions(false);
    onSubmit?.(trimmed);
  }

  function handleFormSubmit(event: FormEvent) {
    event.preventDefault();
    submitPrompt(value);
  }

  function handleKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.nativeEvent.isComposing || event.keyCode === 229) {
      return;
    }
    if (event.key === 'Escape') {
      setOpenSuggestions(false);
    }
  }

  function handleHandoff() {
    if (!draftStore || !onHandoffToWorkbench) {
      return;
    }
    const ticket = draftStore.put({
      owner: handoffOwner,
      text: value,
      context,
    });
    onHandoffToWorkbench(ticket);
  }

  return (
    <div className="gag-root" data-global-ask-bar="true" style={{ position: 'relative' }}>
      <form
        onSubmit={handleFormSubmit}
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: '8px',
          padding: '6px 10px',
          border: '1px solid var(--gag-line-divider)',
          borderRadius: 'var(--gag-radius-pill)',
          background: 'var(--gag-surface)',
        }}
      >
        <IconSearch size={16} />
        <input
          className="gag-input"
          style={{ border: 'none', boxShadow: 'none', padding: '0' }}
          type="search"
          aria-label={placeholder ?? t('Ask anything...')}
          placeholder={placeholder ?? t('Ask anything...')}
          value={value}
          onFocus={() => setOpenSuggestions(true)}
          onChange={(e) => setValue(e.target.value)}
          onKeyDown={handleKeyDown}
        />
        {draftStore && onHandoffToWorkbench ? (
          <button
            type="button"
            className="gag-btn gag-btn-sm"
            onClick={handleHandoff}
            data-handoff-workbench="true"
          >
            {t('Open in workbench')}
          </button>
        ) : null}
        <button
          type="submit"
          className="gag-btn gag-btn-primary gag-btn-sm"
          aria-label={t('Send')}
        >
          <IconSend size={14} />
          <span>{t('Send')}</span>
        </button>
      </form>

      {openSuggestions && filteredSuggestions.length > 0 ? (
        <GagPortal>
          <div
            className="gag-popover"
            role="listbox"
            aria-label={t('Suggested follow-ups')}
            data-global-ask-suggestions="true"
          >
            {filteredSuggestions.map((item) => (
              <button
                key={item.id}
                type="button"
                role="option"
                aria-selected={false}
                className="gag-btn gag-btn-ghost"
                style={{ width: '100%', justifyContent: 'flex-start' }}
                onClick={() => {
                  setValue(item.prompt);
                  submitPrompt(item.prompt);
                }}
              >
                {item.label}
              </button>
            ))}
          </div>
        </GagPortal>
      ) : null}

      {inlineResult ? (
        <div
          className="gag-card"
          style={{ marginTop: '8px' }}
          data-global-ask-inline-result="true"
        >
          <div className="gag-card-body">{inlineResult}</div>
        </div>
      ) : null}
    </div>
  );
}
