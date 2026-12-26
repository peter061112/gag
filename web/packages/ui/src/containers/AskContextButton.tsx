import type { DraftHandoffStore, DraftHandoffTicket } from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import { IconSend } from '../icons.js';

export interface AskContextPayload {
  entityId: string;
  entityType: string;
  route?: string;
  summary?: string;
  presetPrompt?: string;
  metadata?: Readonly<Record<string, unknown>>;
}

export interface AskContextButtonProps {
  context: AskContextPayload;
  label?: string;
  draftStore?: DraftHandoffStore;
  handoffOwner?: string;
  onTrigger: (payload: AskContextPayload, ticket?: DraftHandoffTicket) => void;
  disabled?: boolean;
  className?: string;
}

/**
 * Lightweight context-aware trigger button that hands structured entity context
 * and optional preset prompt via in-memory `draftHandoff` (FUN-122 §2.1.4).
 */
export function AskContextButton({
  context,
  label,
  draftStore,
  handoffOwner = 'default',
  onTrigger,
  disabled = false,
  className,
}: AskContextButtonProps) {
  const t = useGagT();

  function handleClick() {
    let ticket: DraftHandoffTicket | undefined;
    if (draftStore) {
      ticket = draftStore.put({
        owner: handoffOwner,
        text: context.presetPrompt ?? '',
        context: {
          entityId: context.entityId,
          entityType: context.entityType,
          route: context.route,
          summary: context.summary,
        },
        metadata: context.metadata,
      });
    }
    onTrigger(context, ticket);
  }

  return (
    <button
      type="button"
      className={`gag-btn gag-btn-sm ${className ?? ''}`.trim()}
      disabled={disabled}
      onClick={handleClick}
      data-ask-context-button="true"
      data-entity-type={context.entityType}
      data-entity-id={context.entityId}
    >
      <IconSend size={12} />
      <span>{label ?? t('Ask with context')}</span>
    </button>
  );
}
