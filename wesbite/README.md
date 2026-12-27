# KSIP website

Astro builds this single-page site and the map as static files. The Docker development server binds to [localhost:4321](http://localhost:4321/). Run these commands from the KSIP repository root.

```sh
docker compose -p ksip-website -f wesbite/compose.yaml up --build -d
docker compose -p ksip-website -f wesbite/compose.yaml logs -f site
```

Changes under `wesbite/src` reload in the browser. The site uses the shared PNGs in `assets`. Rebuild the image after a dependency change. Stop this preview with `docker compose -p ksip-website -f wesbite/compose.yaml down`.

## Verify and export

```sh
docker build -f wesbite/Dockerfile --target static --output type=local,dest=.cache/ksip-website/dist .
```

The verification stage runs Astro diagnostics, builds the site, then checks the output with Node's test runner. Serve the exported directory at a site root. It contains the font files, images, JavaScript, map and third-party notices. No server runtime or SIP process is needed.

## Content and animation

- `src/data/examples.ts` contains policy extracts from the KSIP Rust, Go, C#, TypeScript and Dart starters. Check those examples and the Docker and generator versions in `src/components/Examples.astro` when releasing KSIP.
- The original vector layers in `src/art` are shared between the static illustration and the Three.js scene. The scene uses orthographic projection, articulated wings and looping flight paths. It pauses offscreen and starts paused for reduced motion. Browsers without WebGL 2 keep the still illustration.
- `src/pages/globe.svg.ts` projects Natural Earth coastline data from `world-atlas`. The network routes illustrate signaling and do not represent live traffic.

For a browser check, open the preview at desktop and phone widths. Check that the bill clears the frame, the map reaches the bottom of the hero, and the pause button stops the flight. Use the arrow keys, Home and End on the language tabs. Check that the generator follows the selection, the copy controls return plain text, and the mobile menu closes with Escape.
