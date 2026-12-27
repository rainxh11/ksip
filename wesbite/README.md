# KSIP website

Astro builds the homepage, documentation, search index and map as static files. The Docker development server binds to [localhost:4321](http://localhost:4321/). Run these commands from the KSIP repository root.

```sh
docker compose -p ksip-website -f wesbite/compose.yaml up --build -d
docker compose -p ksip-website -f wesbite/compose.yaml logs -f site
```

Changes under `wesbite/src` reload in the browser. The site uses the shared PNGs in `assets`. Rebuild the image after changes to dependencies or the source documentation. Stop this preview with `docker compose -p ksip-website -f wesbite/compose.yaml down`.

## Verify and export

```sh
docker build -f wesbite/Dockerfile --target static --output type=local,dest=.cache/ksip-website/dist .
```

The verification stage runs Astro diagnostics, builds the site, then checks the output with Node's test runner. Serve the exported directory at a site root. It contains the font files, images, JavaScript, map and third-party notices. No server runtime or SIP process is needed.

## Deploy on Vercel

Import the repository with the project root set to **the repository root** and the framework preset set to **Other**. The [root configuration](../vercel.json) installs the locked dependencies with `npm ci --prefix wesbite --no-audit --no-fund`, runs `npm --prefix wesbite run build` and publishes only `wesbite/dist`. Keep the parent directories available at build time because the source guides and brand images live alongside `wesbite`. The site requires no server adapter, function, database or running SIP service.

Astro generates absolute canonical URLs, the sitemap and crawler links using [Vercel's production domain](https://vercel.com/docs/environment-variables/system-environment-variables#vercel_project_production_url). If needed, set `KSIP_SITE_URL` to the public origin including `https://` and rebuild. That setting takes priority over `VERCEL_PROJECT_PRODUCTION_URL` and `VERCEL_URL`. With no domain configured, local exports use root-relative links and omit the sitemap and canonical tags. To export for another static host, pass `--build-arg KSIP_SITE_URL=https://your-domain.example` to the Docker build above, substituting the actual origin.

## Documentation

The [guide library](http://localhost:4321/docs/) reads the checked-out KSIP Markdown during the build. It needs no GitHub credentials or live API. The website Dockerfile reproduces the public source layout under `/repo`. Its ignore file excludes the private cache, status ledgers and planning tree.

- `src/lib/guides.mjs` defines the sidebar, follows linked guides, rewrites Markdown links and builds the directory. Extend both its public path allowlist and `Dockerfile.dockerignore` when adding a guide outside the existing paths.
- Each article has a Markdown counterpart at its URL plus `index.md`. The [LLM index](http://localhost:4321/llms.txt) links to core guides and the complete directory. [robots.txt](http://localhost:4321/robots.txt) permits all crawlers.
- `src/lib/questions.mjs` feeds the visible FAQs and the FAQPage schema. Only add questions specific to that guide. Each documentation page includes Article, Product and Organization JSON-LD in its static HTML.
- The overview uses the repository README with a shorter introduction and an illustrated call flow. The other guides use their source text and omit GitHub breadcrumbs. Planning and status references outside the published set appear as file citations. Links to implementation files still point to the source repository.
- Press `/` to search page and section titles. The browser fetches the index on the first query. Use the arrow keys and Enter to follow a result. Escape returns to the guide list. On a phone, open **Guides** to search or **On this page** to jump to a heading.

## Browser checks

Run the static build above into an empty output directory first. Use the existing KSIP browser probe to serve the static files and check them in Chromium. If the probe image is missing, build it with `docker build -t ksip-browser-probe:latest -f lab/browser/app/Dockerfile .`. The probe shares the preview container's isolated loopback and needs no lab services or credentials.

```sh
docker run --rm -d --network none --name ksip-website-static-check \
  --mount "type=bind,source=$PWD/.cache/ksip-website/dist,target=/site,readonly" \
  --entrypoint python3 ksip-browser-probe:latest -m http.server 4321 --bind 127.0.0.1 --directory /site

docker run --rm --network container:ksip-website-static-check --shm-size=1g \
  --mount "type=bind,source=$PWD/wesbite/tests/browser.mjs,target=/app/website-browser.mjs,readonly" \
  --entrypoint node ksip-browser-probe:latest /app/website-browser.mjs

docker stop ksip-website-static-check
```

## Content and animation

- `src/data/examples.ts` contains policy extracts from the KSIP Rust, Go, C#, TypeScript and Dart starters. Check those examples and the Docker and generator versions in `src/components/Examples.astro` when releasing KSIP.
- The original vector layers in `src/art` are shared between the static illustration and the Three.js scene. The scene uses orthographic projection, articulated wings and looping flight paths. It pauses offscreen and starts paused for reduced motion. Browsers without WebGL 2 keep the still illustration.
- `src/pages/globe.svg.ts` projects Natural Earth coastline data from `world-atlas`. The network routes illustrate signaling and do not represent live traffic.

For a browser check, open the preview at desktop and phone widths. Check that the bill clears the frame, the map reaches the bottom of the hero, and the pause button stops the flight. Use the arrow keys, Home and End on the language tabs. Check that the generator follows the selection, sharing a URL such as `/?sdk=go#examples` restores the selected policy, the copy controls return plain text and the mobile menu closes with Escape.
