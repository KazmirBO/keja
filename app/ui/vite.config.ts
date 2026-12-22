import { defineConfig, type Plugin } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

/** The font packages point at .woff2 and .woff files; every web view of the build targets reads .woff2,
 *  so the other ones would only make the program bigger. */
const woff2Only: Plugin = {
  name: 'woff2-only',
  enforce: 'pre',
  transform(code, id) {
    if (!/@fontsource\/.*\.css$/.test(id.replaceAll('\\', '/'))) return null;
    return { code: code.replace(/,\s*url\([^)]+\.woff\)\s*format\(["']woff["']\)/g, ''), map: null };
  },
};

// Tauri expects a fixed port; icons are read from the design/ directory outside the project root.
export default defineConfig({
  plugins: [woff2Only, svelte()],
  clearScreen: false,
  server: { port: 1420, strictPort: true },
  build: {
    target: process.env.TAURI_ENV_PLATFORM === 'windows' ? 'chrome105' : 'safari15',
    sourcemap: !!process.env.TAURI_ENV_DEBUG,
  },
  test: { environment: 'node', testTimeout: 20000, hookTimeout: 20000 },
});
