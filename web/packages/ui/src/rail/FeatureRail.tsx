import { type ReactNode } from 'react';
import {
  parseUrlState,
  patchUrlState,
  type RouterAdapter,
} from '@gag/ui-core';
import { useGagT } from '../i18n.js';
import {
  IconBranch,
  IconCheck,
  IconFile,
  IconFolder,
  IconFullscreen,
  IconMore,
  IconShield,
  IconTerminal,
} from '../icons.js';

export const BUILTIN_RAIL_PANEL_IDS = [
  'tasks',
  'artifacts',
  'subagents',
  'runs',
  'workspace',
  'tree',
  'approvals',
] as const;

export type BuiltinRailPanelId = (typeof BUILTIN_RAIL_PANEL_IDS)[number];
export type RailPanelId = BuiltinRailPanelId | (string & {});

export interface RailPanelDefinition {
  id: RailPanelId;
  labelKey?: string;
  label?: string;
  icon?: ReactNode;
  badgeCount?: number;
  hasLiveActivity?: boolean;
  renderContent?: () => ReactNode;
}

export function getDefaultRailPanels(): RailPanelDefinition[] {
  return [
    { id: 'tasks', labelKey: 'Tasks', icon: <IconCheck size={16} /> },
    { id: 'artifacts', labelKey: 'Artifacts', icon: <IconFile size={16} /> },
    { id: 'subagents', labelKey: 'Subagents', icon: <IconBranch size={16} /> },
    { id: 'runs', labelKey: 'Runs', icon: <IconTerminal size={16} /> },
    { id: 'workspace', labelKey: 'Workspace', icon: <IconFolder size={16} /> },
    { id: 'tree', labelKey: 'Branch tree', icon: <IconBranch size={16} /> },
    { id: 'approvals', labelKey: 'Approvals', icon: <IconShield size={16} /> },
  ];
}

export function parsePanelDeepLink(url: string, prefix?: string): string[] {
  const parsed = parseUrlState(url, { prefix });
  const raw = parsed.query['panel'];
  if (!raw) {
    return [];
  }
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

export function serializePanelDeepLink(
  currentUrl: string,
  openPanels: readonly string[],
  prefix?: string,
): string {
  const value = openPanels.length > 0 ? openPanels.join(',') : null;
  return patchUrlState(currentUrl, { query: { panel: value } }, { prefix });
}

export interface FeatureRailProps {
  panels?: readonly RailPanelDefinition[];
  extraPanels?: readonly RailPanelDefinition[];
  openPanels: readonly string[];
  quiet?: boolean;
  fullscreen?: boolean;
  visibilityMode?: 'private' | 'public' | 'safe';
  onTogglePanel: (panelId: string) => void;
  onToggleFullscreen?: () => void;
  onOpenMoreMenu?: () => void;
  onToggleVisibilityMode?: () => void;
  router?: RouterAdapter;
  urlPrefix?: string;
}

/**
 * Right-edge icon dock fading to 0.35 opacity in quiet reading mode and
 * restoring to 1.0 on hover/focus-within (FUN-123 §3.1).
 */
export function FeatureRail({
  panels,
  extraPanels = [],
  openPanels,
  quiet = false,
  fullscreen = false,
  visibilityMode = 'private',
  onTogglePanel,
  onToggleFullscreen,
  onOpenMoreMenu,
  onToggleVisibilityMode,
  router,
  urlPrefix,
}: FeatureRailProps) {
  const t = useGagT();
  const resolvedPanels = [...(panels ?? getDefaultRailPanels()), ...extraPanels];
  const openSet = new Set(openPanels);

  function handleToggle(panelId: string) {
    onTogglePanel(panelId);
    if (router) {
      const nextOpen = openSet.has(panelId)
        ? openPanels.filter((p) => p !== panelId)
        : [...openPanels, panelId];
      const nextUrl = serializePanelDeepLink(
        router.getCurrentUrl(),
        nextOpen,
        urlPrefix,
      );
      router.replace(nextUrl);
    }
  }

  return (
    <nav
      className="gag-feature-rail"
      aria-label={t('Feature rail')}
      data-feature-rail="true"
      data-quiet={quiet ? 'true' : 'false'}
    >
      {/* Top fixed control group */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
        <button
          type="button"
          className="gag-btn gag-btn-ghost gag-btn-icon"
          aria-label={t('Fullscreen')}
          aria-pressed={fullscreen}
          onClick={onToggleFullscreen}
          data-rail-fullscreen="true"
        >
          <IconFullscreen size={16} />
        </button>
        <button
          type="button"
          className="gag-btn gag-btn-ghost gag-btn-icon"
          aria-label={t('More actions')}
          onClick={onOpenMoreMenu}
          data-rail-more="true"
        >
          <IconMore size={16} />
        </button>
        <button
          type="button"
          className="gag-btn gag-btn-ghost gag-btn-icon"
          aria-label={`mode: ${visibilityMode}`}
          onClick={onToggleVisibilityMode}
          data-rail-visibility={visibilityMode}
        >
          <IconShield size={16} />
        </button>
      </div>

      {/* Pluggable panel triggers */}
      <div
        style={{
          display: 'flex',
          flexDirection: 'column',
          gap: '6px',
          alignItems: 'center',
        }}
      >
        {resolvedPanels.map((panel) => {
          const isOpen = openSet.has(panel.id);
          const label = panel.label ?? (panel.labelKey ? t(panel.labelKey) : panel.id);
          return (
            <button
              key={panel.id}
              type="button"
              className="gag-btn gag-btn-ghost gag-btn-icon"
              aria-label={label}
              aria-pressed={isOpen}
              data-rail-panel={panel.id}
              onClick={() => handleToggle(panel.id)}
              style={{ position: 'relative' }}
            >
              {panel.icon ?? <IconFile size={16} />}
              {panel.badgeCount !== undefined && panel.badgeCount > 0 ? (
                <span
                  className="gag-badge gag-badge-accent gag-tabular"
                  data-panel-badge={panel.id}
                  style={{
                    position: 'absolute',
                    top: '-4px',
                    right: '-4px',
                    padding: '0 4px',
                    fontSize: '10px',
                  }}
                >
                  {panel.badgeCount}
                </span>
              ) : null}
              {panel.hasLiveActivity ? (
                <span
                  className="gag-dot gag-dot-live"
                  data-panel-live={panel.id}
                  style={{
                    position: 'absolute',
                    bottom: '2px',
                    right: '2px',
                  }}
                />
              ) : null}
            </button>
          );
        })}
      </div>
    </nav>
  );
}
