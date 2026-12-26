import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const PKG_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const SRC_ROOT = resolve(PKG_ROOT, 'src');

function walkFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      if (entry === '__tests__') continue;
      out.push(...walkFiles(full));
    } else {
      out.push(full);
    }
  }
  return out;
}

describe('dev-web & FUN-122/147 static compliance gates', () => {
  it('declares zero MUI or Emotion dependencies and React 19 peerDependencies', () => {
    const pkg = JSON.parse(readFileSync(join(PKG_ROOT, 'package.json'), 'utf8')) as {
      name: string;
      dependencies?: Record<string, string>;
      peerDependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    expect(pkg.name).toBe('@gag/ui');
    expect(pkg.peerDependencies?.['react']).toBe('>=19.0.0');
    expect(pkg.peerDependencies?.['react-dom']).toBe('>=19.0.0');
    expect(pkg.dependencies?.['@gag/ui-core']).toBe('*');

    const allDeps = [
      ...Object.keys(pkg.dependencies ?? {}),
      ...Object.keys(pkg.peerDependencies ?? {}),
      ...Object.keys(pkg.devDependencies ?? {}),
    ];
    for (const dep of allDeps) {
      expect(dep.startsWith('@mui/')).toBe(false);
      expect(dep.startsWith('@emotion/')).toBe(false);
    }
  });

  it('enforces Light-Only theme (color-scheme: light, 0 prefers-color-scheme: dark, 0 @media)', () => {
    const tokensCss = readFileSync(join(SRC_ROOT, 'styles/tokens.css'), 'utf8');
    const componentsCss = readFileSync(join(SRC_ROOT, 'styles/components.css'), 'utf8');

    expect(tokensCss).toContain('color-scheme: light;');
    expect(tokensCss).toContain('--gag-code-bg: #0F172A;');
    expect(tokensCss).not.toMatch(/prefers-color-scheme\s*:\s*dark/i);
    expect(componentsCss).not.toMatch(/prefers-color-scheme\s*:\s*dark/i);
    expect(tokensCss).not.toMatch(/@media\b/i);
    expect(componentsCss).not.toMatch(/@media\b/i);
    // Container queries are permitted instead of @media
    expect(componentsCss).toContain('@container');
  });

  it('has zero bare hex color literals inside component CSS and TSX files', () => {
    const componentsCss = readFileSync(join(SRC_ROOT, 'styles/components.css'), 'utf8');
    expect(componentsCss).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);

    const sourceFiles = walkFiles(SRC_ROOT).filter(
      (f) => f.endsWith('.ts') || f.endsWith('.tsx'),
    );
    for (const file of sourceFiles) {
      const content = readFileSync(file, 'utf8');
      expect(content, `Bare hex color found in ${file}`).not.toMatch(
        /['"`]#[0-9a-fA-F]{3,8}['"`]/,
      );
      expect(content, `prefers-color-scheme: dark found in ${file}`).not.toMatch(
        /prefers-color-scheme\s*:\s*dark/i,
      );
    }
  });

  it('contains zero dangerouslySetInnerHTML across all source files', () => {
    const sourceFiles = walkFiles(SRC_ROOT).filter(
      (f) => f.endsWith('.ts') || f.endsWith('.tsx'),
    );
    for (const file of sourceFiles) {
      const content = readFileSync(file, 'utf8');
      expect(content, `dangerouslySetInnerHTML found in ${file}`).not.toContain(
        'dangerouslySetInnerHTML',
      );
    }
  });

  it('contains zero emoji characters across all source and style files', () => {
    const emojiRe = /\p{Extended_Pictographic}/u;
    const files = walkFiles(SRC_ROOT);
    for (const file of files) {
      const content = readFileSync(file, 'utf8');
      expect(emojiRe.test(content), `Emoji detected in ${file}`).toBe(false);
    }
  });

  it('enforces WCAG 2.1 AA >= 4.5:1 color contrast, .gag-sr-only, zero prohibited label aria-label, and strict iframe sandboxing', () => {
    const tokensCss = readFileSync(join(SRC_ROOT, 'styles/tokens.css'), 'utf8');
    const componentsCss = readFileSync(join(SRC_ROOT, 'styles/components.css'), 'utf8');
    expect(componentsCss).toContain('.gag-sr-only');

    const tokenHex = (name: string): string => {
      const m = new RegExp(`${name}:\\s*(#[0-9a-fA-F]{6})\\s*;`).exec(tokensCss);
      expect(m, `Missing hex token ${name}`).not.toBeNull();
      return m![1]!;
    };
    const lum = (hex: string): number => {
      const toLin = (c: number) => {
        const s = c / 255;
        return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
      };
      const r = parseInt(hex.slice(1, 3), 16);
      const g = parseInt(hex.slice(3, 5), 16);
      const b = parseInt(hex.slice(5, 7), 16);
      return 0.2126 * toLin(r) + 0.7152 * toLin(g) + 0.0722 * toLin(b);
    };
    const contrastRatio = (fg: string, bg: string): number => {
      const l1 = lum(fg);
      const l2 = lum(bg);
      return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    };

    const surface = tokenHex('--gag-surface');
    const surfaceMuted = tokenHex('--gag-surface-muted');
    const accent = tokenHex('--gag-ai-accent');
    const accentHover = tokenHex('--gag-ai-accent-hover');
    const accentSoft = tokenHex('--gag-ai-accent-soft');

    expect(contrastRatio(accent, surface)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(accentHover, surface)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(accentHover, accentSoft)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(tokenHex('--gag-text-1'), surfaceMuted)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(tokenHex('--gag-text-2'), surfaceMuted)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(tokenHex('--gag-text-3'), surfaceMuted)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(tokenHex('--gag-info'), tokenHex('--gag-info-soft'))).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(tokenHex('--gag-success'), tokenHex('--gag-success-soft'))).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(tokenHex('--gag-warning'), tokenHex('--gag-warning-soft'))).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(tokenHex('--gag-danger'), tokenHex('--gag-danger-soft'))).toBeGreaterThanOrEqual(4.5);

    const tsxFiles = walkFiles(SRC_ROOT).filter((f) => f.endsWith('.tsx'));
    for (const file of tsxFiles) {
      const content = readFileSync(file, 'utf8');
      expect(content, `Prohibited aria-label on <label> in ${file}`).not.toMatch(
        /<label\b[^>]*\baria-label=/,
      );
      expect(content, `Unsafe iframe allow-scripts in ${file}`).not.toMatch(
        /<iframe\b[^>]*sandbox=["'][^"']*allow-scripts/,
      );
    }
  });
});
