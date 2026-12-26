import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

const appDir = fileURLToPath(new URL('.', import.meta.url));

export default defineConfig({
  plugins: [react()],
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
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    // Keep Vite default content-hashed filenames (`assets/[name]-[hash].[ext]`)
    // per web-cache-policy; never override to unhashed names.
  },
});
