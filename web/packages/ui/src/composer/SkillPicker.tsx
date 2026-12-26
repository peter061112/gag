import { useEffect, useState } from 'react';
import type { EscapeChain, WorkbenchEscapeLevel } from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconClose, IconSearch } from '../icons.js';
import { GagPortal } from '../portal.js';

export interface SkillCatalogItem {
  id: string;
  name: string;
  description?: string;
}

export interface SkillPickerProps {
  catalog: readonly SkillCatalogItem[];
  selectedIds: readonly string[];
  disabled?: boolean;
  initialOpen?: boolean;
  escapeChain?: EscapeChain<WorkbenchEscapeLevel>;
  onChange: (nextIds: string[]) => void;
}

/**
 * Multi-select keyboard-accessible SkillPicker mounted inside the single
 * stable top-level Portal root (FUN-124 §2.3.3).
 */
export function SkillPicker({
  catalog,
  selectedIds,
  disabled = false,
  initialOpen = false,
  escapeChain,
  onChange,
}: SkillPickerProps) {
  const t = useGagT();
  const [open, setOpen] = useState(initialOpen);
  const [query, setQuery] = useState('');

  useEffect(() => {
    if (!open || !escapeChain) return;
    return escapeChain.register('menu', () => {
      setOpen(false);
      return true;
    });
  }, [open, escapeChain]);

  const selectedSet = new Set(selectedIds);
  const filtered = catalog.filter((item) => {
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return (
      item.name.toLowerCase().includes(q) ||
      (item.description ?? '').toLowerCase().includes(q)
    );
  });

  function toggleSkill(id: string) {
    if (disabled) return;
    if (selectedSet.has(id)) {
      onChange(selectedIds.filter((item) => item !== id));
    } else {
      onChange([...selectedIds, id]);
    }
  }

  return (
    <div
      data-skill-picker="true"
      style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}
    >
      <button
        type="button"
        className="gag-btn gag-btn-sm"
        disabled={disabled}
        aria-expanded={open}
        aria-haspopup="listbox"
        onClick={() => setOpen((prev) => !prev)}
      >
        <span>{t('Skills')}</span>
        {selectedIds.length > 0 ? (
          <span className="gag-badge gag-badge-accent gag-tabular">
            {selectedIds.length}
          </span>
        ) : null}
      </button>

      {selectedIds.map((id) => {
        const item = catalog.find((s) => s.id === id);
        if (!item) return null;
        return (
          <span key={id} className="gag-chip" data-selected-skill={id}>
            <span>{item.name}</span>
            <button
              type="button"
              className="gag-btn gag-btn-ghost gag-btn-sm"
              aria-label={`${t('Close')} ${item.name}`}
              disabled={disabled}
              onClick={() => toggleSkill(id)}
            >
              ×
            </button>
          </span>
        );
      })}

      {open ? (
        <GagPortal>
          <div
            className="gag-popover"
            role="dialog"
            aria-label={t('Skills')}
            data-skill-picker-popover="true"
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '8px' }}>
              <IconSearch size={14} />
              <input
                className="gag-input"
                type="search"
                aria-label={t('Search skills')}
                placeholder={t('Search skills')}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
              <button
                type="button"
                className="gag-btn gag-btn-ghost gag-btn-icon"
                aria-label={t('Close')}
                onClick={() => setOpen(false)}
              >
                <IconClose size={14} />
              </button>
            </div>
            <div
              role="listbox"
              aria-multiselectable="true"
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: '4px',
                maxHeight: '220px',
                overflowY: 'auto',
              }}
            >
              {filtered.map((item) => {
                const isSelected = selectedSet.has(item.id);
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    className="gag-btn gag-btn-ghost"
                    style={{ justifyContent: 'space-between', width: '100%' }}
                    onClick={() => toggleSkill(item.id)}
                  >
                    <span>{item.name}</span>
                    {isSelected ? <span className="gag-badge gag-badge-accent">ON</span> : null}
                  </button>
                );
              })}
            </div>
          </div>
        </GagPortal>
      ) : null}
    </div>
  );
}
