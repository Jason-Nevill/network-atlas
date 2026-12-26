import react from '@vitejs/plugin-react';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { defineConfig } from 'vite';

/** tests/test_web.py compares this with the sources, so that nobody forgets to build. */
const mark = () => ({
  name: 'mark',
  closeBundle() {
    const sum = createHash('sha256');
    for (const f of ['index.html', 'package-lock.json', ...readdirSync('src').filter((f) => !f.includes('.test.')).sort().map((f) => `src/${f}`)]) sum.update(f).update(readFileSync(f));
    writeFileSync('../atlas/web/source.sha256', `${sum.digest('hex')}\n`);
  },
});

// The result is committed in ../atlas/web, so that running Network Atlas needs no Node.
export default defineConfig({
  base: './',
  plugins: [react(), mark()],
  build: {
    outDir: '../atlas/web', emptyOutDir: true, assetsInlineLimit: 0, modulePreload: false, chunkSizeWarningLimit: 900,
    rollupOptions: { output: { entryFileNames: 'assets/app.js', assetFileNames: 'assets/app[extname]', codeSplitting: false } },
  },
  server: { proxy: { '/api': 'http://127.0.0.1:8095' } },
});
