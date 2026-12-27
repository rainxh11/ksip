import { defineConfig } from 'astro/config';

const host = process.env.VERCEL_PROJECT_PRODUCTION_URL || process.env.VERCEL_URL;
const site = process.env.KSIP_SITE_URL || (host && 'https://' + host);
if (site) {
  const url = new URL(site);
  if (!['https:', 'http:'].includes(url.protocol) || url.href !== url.origin + '/') {
    throw new Error('KSIP_SITE_URL must be an HTTP(S) origin without credentials, a path, a query or a fragment');
  }
}

export default defineConfig({
  output: 'static',
  build: { format: 'directory' },
  site: site || undefined,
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
