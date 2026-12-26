import { useMemo, useState } from 'react';
import { useGagT } from '../i18n.js';

export interface TemplateFieldSpec {
  id: string;
  label: string;
  kind: 'text' | 'select' | 'boolean';
  required?: boolean;
  options?: readonly string[];
  defaultValue?: string | boolean;
}

export interface TemplateAssistCardProps {
  title?: string;
  promptTemplate: string;
  fields: readonly TemplateFieldSpec[];
  canEdit?: boolean;
  onFillComposer?: (assembledPrompt: string) => void;
  onSendDirect?: (assembledPrompt: string) => void;
}

export function renderPromptTemplate(
  template: string,
  values: Readonly<Record<string, string | boolean>>,
): string {
  return template.replace(/\{\{(\w+)\}\}/g, (_match, key: string) => {
    const val = values[key];
    if (val === undefined) return '';
    return typeof val === 'boolean' ? (val ? 'true' : 'false') : val;
  });
}

/**
 * Parameterized template form supporting text, select, boolean fields with
 * required validation, live prompt preview, and Fill/Send actions (FUN-124 §4.3.4).
 */
export function TemplateAssistCard({
  title,
  promptTemplate,
  fields,
  canEdit = true,
  onFillComposer,
  onSendDirect,
}: TemplateAssistCardProps) {
  const t = useGagT();
  const [values, setValues] = useState<Record<string, string | boolean>>(() => {
    const init: Record<string, string | boolean> = {};
    for (const f of fields) {
      init[f.id] =
        f.defaultValue !== undefined
          ? f.defaultValue
          : f.kind === 'boolean'
            ? false
            : '';
    }
    return init;
  });
  const [validationErrors, setValidationErrors] = useState<Record<string, string>>({});

  const preview = useMemo(
    () => renderPromptTemplate(promptTemplate, values),
    [promptTemplate, values],
  );

  function validate(): boolean {
    const nextErrors: Record<string, string> = {};
    for (const f of fields) {
      if (!f.required) continue;
      const v = values[f.id];
      if (f.kind === 'boolean') {
        if (!v) nextErrors[f.id] = t('Required field');
      } else if (typeof v !== 'string' || v.trim().length === 0) {
        nextErrors[f.id] = t('Required field');
      }
    }
    setValidationErrors(nextErrors);
    return Object.keys(nextErrors).length === 0;
  }

  return (
    <section className="gag-card" data-template-assist-card="true">
      <div className="gag-card-header">
        <span>{title ?? t('Template assistant')}</span>
      </div>
      <div className="gag-card-body">
        {fields.map((field) => {
          const err = validationErrors[field.id];
          return (
            <label
              key={field.id}
              style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}
            >
              <span style={{ fontSize: 'var(--gag-text-xs)' }}>
                {field.label}
                {field.required ? ' *' : ''}
              </span>
              {field.kind === 'boolean' ? (
                <input
                  type="checkbox"
                  disabled={!canEdit}
                  checked={Boolean(values[field.id])}
                  onChange={(e) =>
                    setValues((prev) => ({ ...prev, [field.id]: e.target.checked }))
                  }
                />
              ) : field.kind === 'select' ? (
                <select
                  className="gag-input"
                  disabled={!canEdit}
                  aria-invalid={err ? 'true' : undefined}
                  value={String(values[field.id] ?? '')}
                  onChange={(e) =>
                    setValues((prev) => ({ ...prev, [field.id]: e.target.value }))
                  }
                >
                  <option value="">--</option>
                  {(field.options ?? []).map((opt) => (
                    <option key={opt} value={opt}>
                      {opt}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  className="gag-input"
                  type="text"
                  disabled={!canEdit}
                  aria-invalid={err ? 'true' : undefined}
                  value={String(values[field.id] ?? '')}
                  onChange={(e) =>
                    setValues((prev) => ({ ...prev, [field.id]: e.target.value }))
                  }
                />
              )}
              {err ? (
                <span style={{ color: 'var(--gag-danger)', fontSize: 'var(--gag-text-xs)' }}>
                  {err}
                </span>
              ) : null}
            </label>
          );
        })}

        <div
          className="gag-card"
          style={{ padding: '8px', background: 'var(--gag-surface-muted)' }}
          data-template-preview="true"
        >
          {preview}
        </div>

        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
          {onFillComposer ? (
            <button
              type="button"
              className="gag-btn gag-btn-sm"
              disabled={!canEdit}
              onClick={() => {
                if (validate()) onFillComposer(preview);
              }}
            >
              {t('Fill into composer')}
            </button>
          ) : null}
          {onSendDirect ? (
            <button
              type="button"
              className="gag-btn gag-btn-primary gag-btn-sm"
              disabled={!canEdit}
              onClick={() => {
                if (validate()) onSendDirect(preview);
              }}
            >
              {t('Send directly')}
            </button>
          ) : null}
        </div>
      </div>
    </section>
  );
}
