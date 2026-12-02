import { defineConfig } from 'vite';
import { viteSingleFile } from 'vite-plugin-singlefile';

// Builds ONE self-contained HTML file (no external requests) → verifier/dist/index.html
export default defineConfig({ plugins: [viteSingleFile()], build: { target: 'es2020', chunkSizeWarningLimit: 4000 } });
