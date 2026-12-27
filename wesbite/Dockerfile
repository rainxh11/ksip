FROM oven/bun:1.4.2-alpine@sha256:d888c0ae6c86d7866ff10c5aafdd9077b36aee6455b33dd270fb93c0dd5cef6f AS bun

FROM node:24.23.0-alpine3.23@sha256:5628fc5dfc8988bba1d56977ef27a39c4d42e3f33f6cf59c207e19e1379c8b35 AS dependencies
COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun
ENV ASTRO_TELEMETRY_DISABLED=1
WORKDIR /repo/wesbite
RUN chown node:node /repo/wesbite
USER node
COPY --chown=node:node wesbite/package.json wesbite/bun.lock ./
RUN bun install --frozen-lockfile

FROM dependencies AS dev
COPY --chown=node:node assets/logo.png assets/branding.png /repo/assets/
COPY --parents README.md LICENSE documentations docs sdks benchmarks lab tools config deploy /repo/
COPY --chown=node:node wesbite/astro.config.mjs wesbite/tsconfig.json ./
COPY --chown=node:node wesbite/src ./src/
EXPOSE 4321
CMD ["bun", "run", "dev"]

FROM dev AS verify
ARG KSIP_SITE_URL
ARG VERCEL_PROJECT_PRODUCTION_URL
COPY --chown=node:node wesbite/tests ./tests/
RUN bun run check && bun run build && bun run test

FROM scratch AS static
COPY --from=verify /repo/wesbite/dist /
