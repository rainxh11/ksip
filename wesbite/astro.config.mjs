import { defineConfig } from 'astro/config';

export default defineConfig({
  publicDir: '../assets',
  devToolbar: { enabled: false },
  vite: {
    build: {
      // Cache the artwork across the whole flock and across releases.
      assetsInlineLimit: 0,
      rolldownOptions: {
        output: {
          codeSplitting: {
            groups: [{ name: 'three-core', test: /\/three\/build\/three\.core\.js$/ }],
          },
        },
      },
    },
    server: {
      watch: { usePolling: true, interval: 350 },
    },
  },
});
