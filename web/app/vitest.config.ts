import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const appDir = fileURLToPath(new URL('.', import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      '@gag/ui/styles/tokens.css': resolve(
        appDir,
        '../packages/ui/src/styles/tokens.css',
      ),
      '@gag/ui/styles/components.css': resolve(
        appDir,
        '../packages/ui/src/styles/components.css',
      ),
      '@gag/ui': resolve(appDir, '../packages/ui/dist/index.js'),
      '@gag/ui-core': resolve(appDir, '../packages/core/dist/index.js'),
    },
  },
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts', 'src/**/*.test.tsx'],
  },
});
