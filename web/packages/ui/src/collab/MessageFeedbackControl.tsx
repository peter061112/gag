import { useState } from 'react';
import { useGagT } from '../i18n.js';
import { IconThumbDown, IconThumbUp } from '../icons.js';

export type FeedbackRating = 'none' | 'helpful' | 'unhelpful';

export interface FeedbackSubmission {
  messageId: string;
  rating: FeedbackRating;
  reasons: string[];
  note?: string;
}

export interface MessageFeedbackControlProps {
  messageId: string;
  initialRating?: FeedbackRating;
  reasonOptions?: readonly string[];
  expandOnHelpful?: boolean;
  onSubmitFeedback: (payload: FeedbackSubmission) => void | Promise<void>;
}

/**
 * Structured helpful/unhelpful feedback control with `aria-pressed` toggle,
 * withdrawal on re-click, pluggable reason chips + note, and optimistic update
 * with error rollback (FUN-148 §4.1).
 */
export function MessageFeedbackControl({
  messageId,
  initialRating = 'none',
  reasonOptions = ['事实不准确', '代码未运行通过', '答非所问', '缺少引用来源'],
  expandOnHelpful = false,
  onSubmitFeedback,
}: MessageFeedbackControlProps) {
  const t = useGagT();
  const [rating, setRating] = useState<FeedbackRating>(initialRating);
  const [selectedReasons, setSelectedReasons] = useState<string[]>([]);
  const [note, setNote] = useState('');
  const [detailOpen, setDetailOpen] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  async function applyRating(target: 'helpful' | 'unhelpful') {
    const prevRating = rating;
    const nextRating: FeedbackRating = rating === target ? 'none' : target;
    setErrorMsg(null);
    setRating(nextRating);

    if (nextRating === 'none') {
      setDetailOpen(false);
      setSelectedReasons([]);
      setNote('');
    } else if (nextRating === 'unhelpful' || expandOnHelpful) {
      setDetailOpen(true);
    } else {
      setDetailOpen(false);
    }

    try {
      await onSubmitFeedback({
        messageId,
        rating: nextRating,
        reasons: nextRating === 'none' ? [] : selectedReasons,
        note: nextRating === 'none' ? undefined : note || undefined,
      });
    } catch {
      // Optimistic rollback on failure
      setRating(prevRating);
      setErrorMsg(t('Something went wrong'));
    }
  }

  async function submitDetails() {
    setErrorMsg(null);
    try {
      await onSubmitFeedback({
        messageId,
        rating,
        reasons: selectedReasons,
        note: note.trim() || undefined,
      });
      setDetailOpen(false);
    } catch {
      setErrorMsg(t('Something went wrong'));
    }
  }

  return (
    <div
      data-message-feedback={messageId}
      data-feedback-rating={rating}
      style={{ display: 'inline-flex', flexDirection: 'column', gap: '6px' }}
    >
      <div style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
        <button
          type="button"
          className="gag-btn gag-btn-ghost gag-btn-sm"
          aria-label={t('Helpful')}
          aria-pressed={rating === 'helpful'}
          data-feedback-helpful="true"
          onClick={() => void applyRating('helpful')}
        >
          <IconThumbUp size={13} />
        </button>
        <button
          type="button"
          className="gag-btn gag-btn-ghost gag-btn-sm"
          aria-label={t('Unhelpful')}
          aria-pressed={rating === 'unhelpful'}
          data-feedback-unhelpful="true"
          onClick={() => void applyRating('unhelpful')}
        >
          <IconThumbDown size={13} />
        </button>
      </div>

      {detailOpen && rating !== 'none' ? (
        <div className="gag-card" style={{ padding: '8px' }} data-feedback-detail-form="true">
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px', marginBottom: '6px' }}>
            {reasonOptions.map((reason) => {
              const pressed = selectedReasons.includes(reason);
              return (
                <button
                  key={reason}
                  type="button"
                  className="gag-chip"
                  aria-pressed={pressed}
                  onClick={() =>
                    setSelectedReasons((prev) =>
                      pressed ? prev.filter((r) => r !== reason) : [...prev, reason],
                    )
                  }
                >
                  {reason}
                </button>
              );
            })}
          </div>
          <input
            className="gag-input"
            type="text"
            aria-label={t('Optional feedback note')}
            placeholder={t('Optional feedback note')}
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
          <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '6px' }}>
            <button
              type="button"
              className="gag-btn gag-btn-primary gag-btn-sm"
              onClick={() => void submitDetails()}
            >
              {t('Submit feedback')}
            </button>
          </div>
        </div>
      ) : null}

      {errorMsg ? (
        <span role="alert" style={{ color: 'var(--gag-danger)', fontSize: 'var(--gag-text-xs)' }}>
          {errorMsg}
        </span>
      ) : null}
    </div>
  );
}
