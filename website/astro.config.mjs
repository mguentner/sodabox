// @ts-check
import { defineConfig } from 'astro/config';

import preact from '@astrojs/preact';

import tailwindcss from '@tailwindcss/vite';

// https://astro.build/config
export default defineConfig({
  // absolute URLs for the og: preview tags in src/layouts/Base.astro
  site: 'https://sodabox.dev',
  integrations: [preact()],

  vite: {
    plugins: [tailwindcss()]
  }
});