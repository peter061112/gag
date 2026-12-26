import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import {
  GagMuiDrawer,
  GagMuiThemeBridge,
  GagMuiWorkbench,
  isLightSurfaceColor,
  isReadableLightModeInk,
  mapMuiThemeToGagTokens,
  type MuiThemeLike,
} from './index.js';

const PKG_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));

describe('@gag/ui-mui theme bridge & Light-Only enforcement', () => {
  it('declares optional @mui/material peerDependency and React 19 peerDependencies', () => {
    const pkg = JSON.parse(readFileSync(resolve(PKG_ROOT, 'package.json'), 'utf8')) as {
      name: string;
      peerDependencies: Record<string, string>;
      peerDependenciesMeta?: Record<string, { optional?: boolean }>;
      dependencies: Record<string, string>;
    };
    expect(pkg.name).toBe('@gag/ui-mui');
    expect(pkg.peerDependencies['@mui/material']).toBe('>=6.0.0');
    expect(pkg.peerDependencies['react']).toBe('>=19.0.0');
    expect(pkg.peerDependenciesMeta?.['@mui/material']?.optional).toBe(true);
    expect(pkg.dependencies['@gag/ui']).toBe('*');
    expect(pkg.dependencies['@gag/ui-core']).toBe('*');
  });

  it('maps light MUI palette, typography, shape, and zIndex to --gag-* CSS tokens', () => {
    const muiLightTheme: MuiThemeLike = {
      palette: {
        mode: 'light',
        primary: { main: '#0F766E', dark: '#115E59' },
        info: { main: '#1D4ED8' },
        success: { main: '#15803D' },
        warning: { main: '#B45309' },
        error: { main: '#B91C1C' },
        divider: '#E2E8F0',
        background: { default: '#FFFFFF', paper: '#F8FAFC' },
        text: { primary: '#111827', secondary: '#4B5563', disabled: '#6B7280' },
        action: { hover: '#F1F5F9', selected: '#E2E8F0' },
      },
      typography: {
        fontFamily: 'Inter, sans-serif',
        fontSize: 14,
      },
      shape: {
        borderRadius: 8,
      },
      zIndex: {
        drawer: 1200,
        modal: 1300,
        tooltip: 1500,
      },
    };

    const mapped = mapMuiThemeToGagTokens(muiLightTheme);
    expect(mapped.colorScheme).toBe('light');
    expect(mapped.rejectedDarkMode).toBe(false);
    expect(mapped.cssVars['--gag-surface']).toBe('#FFFFFF');
    expect(mapped.cssVars['--surface']).toBe('#FFFFFF');
    expect(mapped.cssVars['--gag-surface-elevated']).toBe('#F8FAFC');
    expect(mapped.cssVars['--gag-line-divider']).toBe('#E2E8F0');
    expect(mapped.cssVars['--gag-text-1']).toBe('#111827');
    expect(mapped.cssVars['--gag-text-2']).toBe('#4B5563');
    expect(mapped.cssVars['--gag-ai-accent']).toBe('#0F766E');
    expect(mapped.cssVars['--gag-ai-accent-hover']).toBe('#115E59');
    expect(mapped.cssVars['--gag-danger']).toBe('#B91C1C');
    expect(mapped.cssVars['--gag-font-sans']).toBe('Inter, sans-serif');
    expect(mapped.cssVars['--gag-text-base']).toBe('14px');
    expect(mapped.cssVars['--gag-radius-md']).toBe('8px');
    expect(mapped.cssVars['--gag-radius-lg']).toBe('12px');
    expect(mapped.cssVars['--gag-z-drawer']).toBe('1200');
    expect(mapped.cssVars['--gag-z-modal']).toBe('1300');
    expect(mapped.cssVars['--gag-z-toast']).toBe('1500');
  });

  it('strictly enforces Light-Only mode when host MUI theme uses dark mode or dark surfaces', () => {
    const darkTheme: MuiThemeLike = {
      palette: {
        mode: 'dark',
        background: { default: '#121212', paper: '#1E1E1E' },
        text: { primary: '#FFFFFF', secondary: '#CCCCCC' },
        primary: { main: '#10A37F' },
      },
    };

    const mappedDark = mapMuiThemeToGagTokens(darkTheme);
    expect(mappedDark.colorScheme).toBe('light');
    expect(mappedDark.rejectedDarkMode).toBe(true);
    expect(mappedDark.cssVars['--gag-surface']).toBeUndefined();
    expect(mappedDark.cssVars['--gag-text-1']).toBeUndefined();
    // Accent still maps cleanly
    expect(mappedDark.cssVars['--gag-ai-accent']).toBe('#10A37F');

    // Even if mode claims "light", luminance guards reject dark backgrounds & white ink
    expect(isLightSurfaceColor('#121212')).toBe(false);
    expect(isLightSurfaceColor('#FFFFFF')).toBe(true);
    expect(isReadableLightModeInk('#FFFFFF')).toBe(false);
    expect(isReadableLightModeInk('#0D0D0D')).toBe(true);

    const poisonedLightTheme: MuiThemeLike = {
      palette: {
        mode: 'light',
        background: { default: '#0B0F19' },
        text: { primary: '#FAFAFA' },
        primary: { main: '#10A37F; background: url(javascript:alert(1))' },
      },
    };
    const mappedPoisoned = mapMuiThemeToGagTokens(poisonedLightTheme);
    expect(mappedPoisoned.cssVars['--gag-surface']).toBeUndefined();
    expect(mappedPoisoned.cssVars['--gag-text-1']).toBeUndefined();
    expect(mappedPoisoned.cssVars['--gag-ai-accent']).toBeUndefined();
  });

  it('renders GagMuiThemeBridge, GagMuiWorkbench, and GagMuiDrawer cleanly in pure-Node SSR', () => {
    const theme: MuiThemeLike = {
      palette: {
        mode: 'light',
        primary: { main: '#10A37F', dark: '#0E8C6D' },
        background: { default: '#FFFFFF' },
      },
      shape: { borderRadius: 10 },
    };

    const bridgeHtml = renderToStaticMarkup(
      <GagMuiThemeBridge theme={theme}>
        <span>Bridge Child</span>
      </GagMuiThemeBridge>,
    );
    expect(bridgeHtml).toContain('data-gag-mui-bridge="true"');
    expect(bridgeHtml).toContain('data-color-scheme="light"');
    expect(bridgeHtml).toContain('color-scheme:light');
    expect(bridgeHtml).toContain('--gag-ai-accent:#10A37F');
    expect(bridgeHtml).toContain('--gag-radius-md:10px');

    const wbHtml = renderToStaticMarkup(
      <GagMuiWorkbench
        theme={theme}
        header={<h1>MUI Bridged Workbench</h1>}
        transcript={<div data-ssr-msg="true">Hello from MUI bridge</div>}
      />,
    );
    expect(wbHtml).toContain('data-gag-mui-bridge="true"');
    expect(wbHtml).toContain('class="gag-root gag-workbench"');
    expect(wbHtml).toContain('MUI Bridged Workbench');
    expect(wbHtml).toContain('Hello from MUI bridge');

    const drawerHtml = renderToStaticMarkup(
      <GagMuiDrawer
        theme={{ palette: { mode: 'dark' } }}
        open
        title="快捷助手"
        context={{ entityType: 'session', entityId: 'sess-42' }}
        onClose={() => undefined}
        transcript={<div>Drawer transcript</div>}
      />,
    );
    expect(drawerHtml).toContain('data-dark-mode-blocked="true"');
    expect(drawerHtml).toContain('data-quick-assistant-drawer="true"');
    expect(drawerHtml).toContain('session: sess-42');
    expect(drawerHtml).toContain('Drawer transcript');
  });

  it('handles null/undefined theme, px string borderRadius, and RGB luminance guards cleanly', () => {
    const empty = mapMuiThemeToGagTokens(null);
    expect(empty.colorScheme).toBe('light');
    expect(empty.rejectedDarkMode).toBe(false);
    expect(Object.keys(empty.cssVars)).toHaveLength(0);

    const strRadius = mapMuiThemeToGagTokens({
      palette: {
        mode: 'light',
        background: { default: 'rgb(255, 255, 255)' },
        text: { primary: 'rgb(17, 24, 39)' },
      },
      shape: { borderRadius: '12px' },
    });
    expect(strRadius.cssVars['--gag-surface']).toBe('rgb(255, 255, 255)');
    expect(strRadius.cssVars['--gag-text-1']).toBe('rgb(17, 24, 39)');
    expect(strRadius.cssVars['--gag-radius-md']).toBe('12px');
    expect(strRadius.cssVars['--gag-radius-lg']).toBe('16px');
  });

  it('passes static Light-Only, zero-emoji, and zero-dangerouslySetInnerHTML checks', () => {
    const src = readFileSync(resolve(PKG_ROOT, 'src/index.ts'), 'utf8');
    const darkRe = new RegExp('prefers-color-scheme\\s*:\\s*dark', 'i');
    const emojiRe = /\p{Extended_Pictographic}/u;
    expect(darkRe.test(src)).toBe(false);
    expect(emojiRe.test(src)).toBe(false);
    expect(src).not.toContain('dangerouslySetInnerHTML');
  });
});
