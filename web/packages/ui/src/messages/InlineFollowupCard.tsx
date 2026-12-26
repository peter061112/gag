import { useState, type FormEvent } from 'react';
import { useGagT } from '../i18n.js';

export interface FollowupFieldSpec {
  id: string;
  label: string;
  placeholder?: string;
  options?: readonly string[];
}

export interface InlineFollowupCardProps {
  title?: string;
  fields: readonly FollowupFieldSpec[];
  canEdit?: boolean;
  onSubmit: (values: Record<string, string>) => void;
  onDismiss?: () => void;
}

/**
 * Non-blocking supplemental information card that lets users optionally provide
 * structured follow-up fields without blocking the composer or live stream
 * (FUN-124 §4.3.3).
 */
export function InlineFollowupCard({
  title,
  fields,
  canEdit = true,
  onSubmit,
  onDismiss,
}: InlineFollowupCardProps) {
  const t = useGagT();
  const [values, setValues] = useState<Record<string, string>>({});

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    if (!canEdit) return;
    onSubmit(values);
  }

  return (
    <form
      className="gag-card"
      onSubmit={handleSubmit}
      data-inline-followup-card="true"
      data-non-blocking="true"
    >
      <div className="gag-card-header">
        <span>{title ?? t('Additional information')}</span>
        {onDismiss ? (
          <button
            type="button"
            className="gag-btn gag-btn-ghost gag-btn-sm"
            onClick={onDismiss}
          >
            {t('Close')}
          </button>
        ) : null}
      </div>
      <div className="gag-card-body">
        {fields.map((field) => (
          <label
            key={field.id}
            style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}
          >
            <span style={{ fontSize: 'var(--gag-text-xs)' }}>{field.label}</span>
            {field.options && field.options.length > 0 ? (
              <select
                className="gag-input"
                disabled={!canEdit}
                value={values[field.id] ?? ''}
                onChange={(e) =>
                  setValues((prev) => ({ ...prev, [field.id]: e.target.value }))
                }
              >
                <option value="">--</option>
                {field.options.map((opt) => (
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
                placeholder={field.placeholder}
                value={values[field.id] ?? ''}
                onChange={(e) =>
                  setValues((prev) => ({ ...prev, [field.id]: e.target.value }))
                }
              />
            )}
          </label>
        ))}
        <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
          <button
            type="submit"
            className="gag-btn gag-btn-primary gag-btn-sm"
            disabled={!canEdit}
          >
            {t('Send')}
          </button>
        </div>
      </div>
    </form>
  );
}
