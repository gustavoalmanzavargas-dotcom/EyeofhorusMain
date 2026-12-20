import path from 'path';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// NOTE: GEMINI_API_KEY is a server-only secret (used by server.ts via
// process.env). It must never be injected into the client bundle via
// `define` -- anything defined here ships to every browser. No client
// code reads process.env.API_KEY / process.env.GEMINI_API_KEY.
export default defineConfig(() => {
    return {
      server: {
        port: 3000,
        host: '0.0.0.0',
      },
      plugins: [react()],
      build: {
        // Phase 14 code protection: minified client, no source maps
        // in shipped bundles (scripts/protect-bundle.mjs adds the
        // watermark banner + integrity manifest at packaging time).
        minify: 'esbuild' as const,
        sourcemap: false,
      },
      resolve: {
        alias: {
          '@': path.resolve(__dirname, '.'),
        }
      }
    };
});
