FROM node:24.23.0-alpine3.23@sha256:5628fc5dfc8988bba1d56977ef27a39c4d42e3f33f6cf59c207e19e1379c8b35 AS dependencies
ENV ASTRO_TELEMETRY_DISABLED=1
WORKDIR /repo/wesbite
RUN chown node:node /repo/wesbite
USER node
COPY --chown=node:node wesbite/package*.json ./
RUN npm ci --no-audit --no-fund

FROM dependencies AS dev
COPY --chown=node:node assets/logo.png assets/branding.png /repo/assets/
COPY --parents README.md LICENSE documentations docs sdks benchmarks lab tools config deploy /repo/
COPY --chown=node:node wesbite/astro.config.mjs wesbite/tsconfig.json ./
COPY --chown=node:node wesbite/src ./src/
EXPOSE 4321
CMD ["npm", "run", "dev"]

FROM dev AS verify
ARG KSIP_SITE_URL
ARG VERCEL_PROJECT_PRODUCTION_URL
COPY --chown=node:node wesbite/tests ./tests/
RUN npm run check && npm run build && npm test

FROM scratch AS static
COPY --from=verify /repo/wesbite/dist /
