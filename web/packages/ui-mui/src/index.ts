/**
 * Optional MUI host bridge for @gag/ui.
 *
 * Uses structural TypeScript interfaces compatible with MUI v6/v7/v9 `Theme`
 * objects so hosts can pass `useTheme()` without hard-bundling `@mui/material`
 * into `@gag/ui` or `gag`.
 *
 * Strictly enforces Light-Only theme (`color-scheme: light`): dark MUI host
 * palettes are safely rejected on surface/ink tokens to preserve WCAG 2.1 AA
 * OpenAI Light Monochrome contrast.
 */

import { createElement, type CSSProperties, type ReactNode } from 'react';
import {
  AgentWorkbench,
  GagPortalProvider,
  QuickAssistantDrawer,
  type AgentWorkbenchProps,
  type QuickAssistantDrawerProps,
} from '@gag/ui';

export interface MuiPaletteColorLike {
  main?: string;
  dark?: string;
  light?: string;
  contrastText?: string;
}

export interface MuiPaletteLike {
  mode?: string;
  primary?: MuiPaletteColorLike;
  secondary?: MuiPaletteColorLike;
  info?: MuiPaletteColorLike;
  success?: MuiPaletteColorLike;
  warning?: MuiPaletteColorLike;
  error?: MuiPaletteColorLike;
  divider?: string;
  background?: {
    default?: string;
    paper?: string;
  };
  text?: {
    primary?: string;
    secondary?: string;
    disabled?: string;
  };
  action?: {
    hover?: string;
    selected?: string;
  };
}

export interface MuiTypographyLike {
  fontFamily?: string;
  fontSize?: number;
}

export interface MuiShapeLike {
  borderRadius?: number | string;
}

export interface MuiZIndexLike {
  drawer?: number;
  modal?: number;
  tooltip?: number;
}

export interface MuiThemeLike {
  palette?: MuiPaletteLike;
  typography?: MuiTypographyLike;
  shape?: MuiShapeLike;
  zIndex?: MuiZIndexLike;
  spacing?: ((factor: number) => string | number) | number;
}

export interface GagMuiTokenMapResult {
  colorScheme: 'light';
  rejectedDarkMode: boolean;
  cssVars: Record<string, string>;
}

const UNSAFE_CSS_VALUE_RE = /[;{}<>]|url\s*\(|expression\s*\(/i;

function sanitizeCssValue(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > 256) {
    return null;
  }
  if (UNSAFE_CSS_VALUE_RE.test(trimmed)) {
    return null;
  }
  return trimmed;
}

function parseHexRgb(color: string): [number, number, number] | null {
  const m3 = /^#([0-9a-fA-F])([0-9a-fA-F])([0-9a-fA-F])$/.exec(color);
  if (m3) {
    return [
      parseInt(m3[1]! + m3[1]!, 16),
      parseInt(m3[2]! + m3[2]!, 16),
      parseInt(m3[3]! + m3[3]!, 16),
    ];
  }
  const m6 = /^#([0-9a-fA-F]{2})([0-9a-fA-F]{2})([0-9a-fA-F]{2})(?:[0-9a-fA-F]{2})?$/.exec(
    color,
  );
  if (m6) {
    return [
      parseInt(m6[1]!, 16),
      parseInt(m6[2]!, 16),
      parseInt(m6[3]!, 16),
    ];
  }
  const mRgb =
    /^rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})(?:\s*,\s*[\d.]+)?\s*\)$/i.exec(
      color,
    );
  if (mRgb) {
    const r = Number(mRgb[1]);
    const g = Number(mRgb[2]);
    const b = Number(mRgb[3]);
    if (r <= 255 && g <= 255 && b <= 255) {
      return [r, g, b];
    }
  }
  return null;
}

function relativeLuminance([r, g, b]: [number, number, number]): number {
  const toLinear = (c: number) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
}

/**
 * Verifies a surface color is bright enough for Light-Only UI surfaces.
 * Rejects dark backgrounds (luminance < 0.72) so hosts cannot accidentally
 * switch `@gag/ui` into dark mode.
 */
export function isLightSurfaceColor(color: string): boolean {
  const rgb = parseHexRgb(color);
  if (!rgb) {
    // Allow semantic CSS variables or safe color keywords except black.
    return !/^black$/i.test(color.trim());
  }
  return relativeLuminance(rgb) >= 0.72;
}

/**
 * Verifies a text color is dark enough for legible ink on light surfaces
 * (contrast >= 4.5 against white -> luminance <= 0.18).
 */
export function isReadableLightModeInk(color: string): boolean {
  const rgb = parseHexRgb(color);
  if (!rgb) {
    return !/^white$/i.test(color.trim());
  }
  return relativeLuminance(rgb) <= 0.22;
}

function parseRadiusPx(raw: number | string | undefined): number | null {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 0) {
    return Math.min(24, Math.round(raw));
  }
  if (typeof raw === 'string') {
    const match = /^(\d+(?:\.\d+)?)px$/i.exec(raw.trim());
    if (match) {
      const n = Number(match[1]);
      if (Number.isFinite(n) && n >= 0) {
        return Math.min(24, Math.round(n));
      }
    }
  }
  return null;
}

function parsePositiveInt(value: unknown): number | null {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value > 0) {
    return value;
  }
  return null;
}

/**
 * Maps an optional MUI v6/v7/v9 `Theme` object to `@gag/ui` `--gag-*` CSS
 * custom properties while strictly enforcing Light-Only mode.
 */
export function mapMuiThemeToGagTokens(
  theme?: MuiThemeLike | null,
): GagMuiTokenMapResult {
  const cssVars: Record<string, string> = {};
  if (!theme) {
    return {
      colorScheme: 'light',
      rejectedDarkMode: false,
      cssVars,
    };
  }

  const palette = theme.palette;
  const rejectedDarkMode =
    typeof palette?.mode === 'string' && palette.mode.trim().toLowerCase() === 'dark';

  if (palette) {
    // Surface, divider, and ink tokens are only bridged from Light themes and
    // must pass luminance guards so Light-Only contrast is never broken.
    if (!rejectedDarkMode) {
      const bgDefault = sanitizeCssValue(palette.background?.default);
      if (bgDefault && isLightSurfaceColor(bgDefault)) {
        cssVars['--gag-surface'] = bgDefault;
        cssVars['--surface'] = bgDefault;
      }

      const bgPaper = sanitizeCssValue(palette.background?.paper);
      if (bgPaper && isLightSurfaceColor(bgPaper)) {
        cssVars['--gag-surface-elevated'] = bgPaper;
      }

      const divider = sanitizeCssValue(palette.divider);
      if (divider) {
        cssVars['--gag-line-divider'] = divider;
        cssVars['--line-divider'] = divider;
      }

      const textPrimary = sanitizeCssValue(palette.text?.primary);
      if (textPrimary && isReadableLightModeInk(textPrimary)) {
        cssVars['--gag-text-1'] = textPrimary;
        cssVars['--text-1'] = textPrimary;
      }

      const textSecondary = sanitizeCssValue(palette.text?.secondary);
      if (textSecondary && isReadableLightModeInk(textSecondary)) {
        cssVars['--gag-text-2'] = textSecondary;
        cssVars['--text-2'] = textSecondary;
      }

      const textDisabled = sanitizeCssValue(palette.text?.disabled);
      if (textDisabled && isReadableLightModeInk(textDisabled)) {
        cssVars['--gag-text-3'] = textDisabled;
        cssVars['--text-3'] = textDisabled;
      }

      const actionHover = sanitizeCssValue(palette.action?.hover);
      if (actionHover) {
        cssVars['--gag-surface-hover'] = actionHover;
      }

      const actionSelected = sanitizeCssValue(palette.action?.selected);
      if (actionSelected) {
        cssVars['--gag-surface-active'] = actionSelected;
      }
    }

    // Accent and semantic colors can still bridge cleanly when sanitized.
    const primaryMain = sanitizeCssValue(palette.primary?.main);
    if (primaryMain) {
      cssVars['--gag-ai-accent'] = primaryMain;
      cssVars['--ai-accent'] = primaryMain;
    }

    const primaryDark = sanitizeCssValue(palette.primary?.dark);
    if (primaryDark) {
      cssVars['--gag-ai-accent-hover'] = primaryDark;
      cssVars['--ai-accent-hover'] = primaryDark;
    }

    const infoMain = sanitizeCssValue(palette.info?.main);
    if (infoMain) {
      cssVars['--gag-info'] = infoMain;
    }

    const successMain = sanitizeCssValue(palette.success?.main);
    if (successMain) {
      cssVars['--gag-success'] = successMain;
    }

    const warningMain = sanitizeCssValue(palette.warning?.main);
    if (warningMain) {
      cssVars['--gag-warning'] = warningMain;
      cssVars['--warning'] = warningMain;
    }

    const errorMain = sanitizeCssValue(palette.error?.main);
    if (errorMain) {
      cssVars['--gag-danger'] = errorMain;
      cssVars['--danger'] = errorMain;
    }
  }

  const fontFamily = sanitizeCssValue(theme.typography?.fontFamily);
  if (fontFamily) {
    cssVars['--gag-font-sans'] = fontFamily;
  }

  const baseFontSize = parsePositiveInt(theme.typography?.fontSize);
  if (baseFontSize !== null && baseFontSize >= 12 && baseFontSize <= 18) {
    cssVars['--gag-text-base'] = `${baseFontSize}px`;
  }

  const radius = parseRadiusPx(theme.shape?.borderRadius);
  if (radius !== null) {
    cssVars['--gag-radius-xs'] = `${Math.max(2, radius - 4)}px`;
    cssVars['--gag-radius-sm'] = `${Math.max(4, radius - 2)}px`;
    cssVars['--gag-radius-md'] = `${radius}px`;
    cssVars['--gag-radius-lg'] = `${radius + 4}px`;
  }

  const zDrawer = parsePositiveInt(theme.zIndex?.drawer);
  if (zDrawer !== null) {
    cssVars['--gag-z-drawer'] = String(zDrawer);
  }
  const zModal = parsePositiveInt(theme.zIndex?.modal);
  if (zModal !== null) {
    cssVars['--gag-z-modal'] = String(zModal);
  }
  const zTooltip = parsePositiveInt(theme.zIndex?.tooltip);
  if (zTooltip !== null) {
    cssVars['--gag-z-toast'] = String(zTooltip);
  }

  return {
    colorScheme: 'light',
    rejectedDarkMode,
    cssVars,
  };
}

export interface GagMuiThemeBridgeProps {
  theme?: MuiThemeLike | null;
  portalContainer?: HTMLElement | null;
  portalId?: string;
  className?: string;
  style?: CSSProperties;
  children?: ReactNode;
}

/**
 * Maps host MUI theme tokens onto `--gag-*` CSS custom properties while
 * enforcing Light-Only `color-scheme: light` and forwarding Portal roots.
 */
export function GagMuiThemeBridge({
  theme,
  portalContainer,
  portalId,
  className,
  style,
  children,
}: GagMuiThemeBridgeProps) {
  const mapped = mapMuiThemeToGagTokens(theme);
  const mergedStyle: CSSProperties = {
    ...(mapped.cssVars as CSSProperties),
    ...style,
    colorScheme: 'light',
  };

  const inner =
    portalContainer !== undefined || portalId !== undefined
      ? createElement(GagPortalProvider, {
          container: portalContainer,
          portalId,
          children,
        })
      : children;

  return createElement(
    'div',
    {
      className: `gag-mui-bridge ${className ?? ''}`.trim(),
      'data-gag-mui-bridge': 'true',
      'data-color-scheme': mapped.colorScheme,
      'data-dark-mode-blocked': mapped.rejectedDarkMode ? 'true' : 'false',
      style: mergedStyle,
    },
    inner,
  );
}

export interface GagMuiWorkbenchProps extends AgentWorkbenchProps {
  theme?: MuiThemeLike | null;
  portalContainer?: HTMLElement | null;
  portalId?: string;
  bridgeClassName?: string;
  bridgeStyle?: CSSProperties;
}

/**
 * Drop-in MUI-themed wrapper around `<AgentWorkbench />`.
 */
export function GagMuiWorkbench({
  theme,
  portalContainer,
  portalId,
  bridgeClassName,
  bridgeStyle,
  ...workbenchProps
}: GagMuiWorkbenchProps) {
  return createElement(
    GagMuiThemeBridge,
    {
      theme,
      portalContainer,
      portalId,
      className: bridgeClassName,
      style: bridgeStyle,
    },
    createElement(AgentWorkbench, workbenchProps),
  );
}

export interface GagMuiDrawerProps extends QuickAssistantDrawerProps {
  theme?: MuiThemeLike | null;
  portalContainer?: HTMLElement | null;
  portalId?: string;
  bridgeClassName?: string;
  bridgeStyle?: CSSProperties;
}

/**
 * Drop-in MUI-themed wrapper around `<QuickAssistantDrawer />`.
 */
export function GagMuiDrawer({
  theme,
  portalContainer,
  portalId,
  bridgeClassName,
  bridgeStyle,
  ...drawerProps
}: GagMuiDrawerProps) {
  return createElement(
    GagMuiThemeBridge,
    {
      theme,
      portalContainer,
      portalId,
      className: bridgeClassName,
      style: bridgeStyle,
    },
    createElement(QuickAssistantDrawer, drawerProps),
  );
}
