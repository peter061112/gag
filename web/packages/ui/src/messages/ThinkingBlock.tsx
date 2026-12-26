import { useEffect, useState } from 'react';
import { useGagT } from '../i18n.js';
import { IconChevronDown, IconChevronRight } from '../icons.js';

export interface ThinkingBlockProps {
  thinking: string;
  firstContentReceived: boolean;
  durationMs?: number;
}

/**
 * Independent reasoning/thinking accordion consuming `think.delta`.
 * Automatically expands while thinking precedes the first content delta, and
 * auto-collapses once the first `content.delta` arrives showing elapsed seconds
 * (FUN-124 §4.2.1).
 */
export function ThinkingBlock({
  thinking,
  firstContentReceived,
  durationMs,
}: ThinkingBlockProps) {
  const t = useGagT();
  const [expanded, setExpanded] = useState<boolean>(!firstContentReceived);
  const [userToggled, setUserToggled] = useState<boolean>(false);

  useEffect(() => {
    if (firstContentReceived && !userToggled) {
      setExpanded(false);
    }
  }, [firstContentReceived, userToggled]);

  if (!thinking) {
    return null;
  }

  const secondsText =
    durationMs !== undefined ? (durationMs / 1000).toFixed(1) : undefined;

  return (
    <div
      className="gag-card"
      data-thinking-block="true"
      data-thinking-expanded={expanded ? 'true' : 'false'}
    >
      <button
        type="button"
        className="gag-card-header"
        style={{ border: 'none', width: '100%', cursor: 'pointer', textAlign: 'left' }}
        aria-expanded={expanded}
        onClick={() => {
          setUserToggled(true);
          setExpanded((prev) => !prev);
        }}
      >
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
          {expanded ? <IconChevronDown size={14} /> : <IconChevronRight size={14} />}
          <span>
            {secondsText
              ? t('Thought for {{seconds}}s', { seconds: secondsText })
              : t('Thinking')}
          </span>
        </span>
      </button>
      {expanded ? (
        <div
          className="gag-card-body"
          style={{
            color: 'var(--gag-text-2)',
            fontSize: 'var(--gag-text-sm)',
            whiteSpace: 'pre-wrap',
          }}
          data-thinking-content="true"
        >
          {thinking}
        </div>
      ) : null}
    </div>
  );
}
