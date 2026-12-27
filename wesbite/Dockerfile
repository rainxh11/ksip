FROM oven/bun:1.4.2-alpine@sha256:d888c0ae6c86d7866ff10c5aafdd9077b36aee6455b33dd270fb93c0dd5cef6f AS build
WORKDIR /repo/wesbite
COPY wesbite/package.json wesbite/bun.lock ./
RUN bun install --frozen-lockfile
COPY . /repo/
ARG KSIP_SITE_URL
ARG VERCEL_PROJECT_PRODUCTION_URL
ENV ASTRO_TELEMETRY_DISABLED=1
RUN bun --bun run check && bun run build && bun test tests/*.test.mjs

FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
COPY --from=build /repo/wesbite/dist/ /usr/share/caddy/
USER nobody
