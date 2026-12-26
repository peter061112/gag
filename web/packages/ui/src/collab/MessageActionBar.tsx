import { useEffect, useState, type ReactNode } from 'react';
import { useGagT } from '../i18n.js';
import { IconBranch, IconCheck, IconCopy, IconLink, IconRefresh } from '../icons.js';
import { COPY_FEEDBACK_MS } from '../rail/ArtifactCards.js';
import {
  MessageFeedbackControl,
  type FeedbackRating,
  type FeedbackSubmission,
} from './MessageFeedbackControl.js';

export interface MessageActionContext {
  messageId: string;
  role: 'user' | 'assistant';
  content: string;
  canEdit: boolean;
}

export interface TailActionDefinition {
  id: string;
  label: string;
  icon?: ReactNode;
  requiresEdit?: boolean;
  visible?: (ctx: MessageActionContext) => boolean;
  onAction: (ctx: MessageActionContext) => void;
}

export interface MessageActionBarProps {
  messageId: string;
  role: 'user' | 'assistant';
  content: string;
  canEdit?: boolean;
  initialFeedback?: FeedbackRating;
  feedbackReasons?: readonly string[];
  tailActions?: readonly TailActionDefinition[];
  onCopy?: (content: string) => void;
  onCopyAnchor?: (messageId: string) => void;
  onEditAndFork?: (messageId: string) => void;
  onRegenerateBranch?: (messageId: string) => void;
  onSubmitFeedback?: (payload: FeedbackSubmission) => void | Promise<void>;
}

/**
 * Extensible message tail action bar with built-in copy, edit-and-fork /
 * regenerate branch, anchor link copy, structured feedback, and declarative
 * `tailActions` slots strictly enforcing `requiresEdit` against `canEdit=false`
 * (FUN-148 §4.2).
 */
export function MessageActionBar({
  messageId,
  role,
  content,
  canEdit = true,
  initialFeedback = 'none',
  feedbackReasons,
  tailActions = [],
  onCopy,
  onCopyAnchor,
  onEditAndFork,
  onRegenerateBranch,
  onSubmitFeedback,
}: MessageActionBarProps) {
  const t = useGagT();
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), COPY_FEEDBACK_MS);
    return () => clearTimeout(timer);
  }, [copied]);

  const ctx: MessageActionContext = { messageId, role, content, canEdit };

  return (
    <div
      data-message-action-bar={messageId}
      data-can-edit={canEdit ? 'true' : 'false'}
      style={{
        display: 'flex',
        alignItems: 'center',
        gap: '4px',
        flexWrap: 'wrap',
        marginTop: '6px',
      }}
    >
      <button
        type="button"
        className="gag-btn gag-btn-ghost gag-btn-sm"
        aria-label={t('Copy message')}
        onClick={() => {
          onCopy?.(content);
          if (typeof navigator !== 'undefined' && navigator.clipboard) {
            void navigator.clipboard.writeText(content);
          }
          setCopied(true);
        }}
      >
        {copied ? <IconCheck size={12} /> : <IconCopy size={12} />}
        <span>{copied ? t('Copied') : t('Copy message')}</span>
      </button>

      {role === 'user' && onEditAndFork ? (
        <button
          type="button"
          className="gag-btn gag-btn-ghost gag-btn-sm"
          disabled={!canEdit}
          data-edit-and-fork={messageId}
          onClick={() => {
            if (canEdit) onEditAndFork(messageId);
          }}
        >
          <IconBranch size={12} />
          <span>{t('Edit and fork')}</span>
        </button>
      ) : null}

      {role === 'assistant' && onRegenerateBranch ? (
        <button
          type="button"
          className="gag-btn gag-btn-ghost gag-btn-sm"
          disabled={!canEdit}
          data-regenerate-branch={messageId}
          onClick={() => {
            if (canEdit) onRegenerateBranch(messageId);
          }}
        >
          <IconRefresh size={12} />
          <span>{t('Regenerate branch')}</span>
        </button>
      ) : null}

      {onCopyAnchor ? (
        <button
          type="button"
          className="gag-btn gag-btn-ghost gag-btn-sm"
          aria-label={t('Copy link anchor')}
          onClick={() => onCopyAnchor(messageId)}
        >
          <IconLink size={12} />
        </button>
      ) : null}

      {role === 'assistant' && onSubmitFeedback ? (
        <MessageFeedbackControl
          messageId={messageId}
          initialRating={initialFeedback}
          reasonOptions={feedbackReasons}
          onSubmitFeedback={onSubmitFeedback}
        />
      ) : null}

      {tailActions.map((action) => {
        if (action.visible && !action.visible(ctx)) {
          return null;
        }
        const disabled = Boolean(action.requiresEdit && !canEdit);
        return (
          <button
            key={action.id}
            type="button"
            className="gag-btn gag-btn-ghost gag-btn-sm"
            disabled={disabled}
            data-tail-action={action.id}
            onClick={() => {
              if (!disabled) action.onAction(ctx);
            }}
          >
            {action.icon}
            <span>{action.label}</span>
          </button>
        );
      })}
    </div>
  );
}
