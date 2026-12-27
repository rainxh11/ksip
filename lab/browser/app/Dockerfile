FROM mcr.microsoft.com/playwright:v1.56.1-noble@sha256:42f02d323c310069b4d54c94bd91a608966a486c3492c48ae0b1cea747ec5ca2
USER root
RUN apt-get update && apt-get install -y --no-install-recommends libnss3-tools=2:3.98-1ubuntu0.3 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY lab/browser/app/package.json lab/browser/app/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY lab/browser/app/index.html lab/browser/app/tsconfig.json lab/browser/app/playwright.config.ts ./
COPY lab/browser/app/src ./src
COPY lab/browser/app/tests ./tests
COPY lab/browser/app/run-tests.sh ./run-tests.sh
RUN sed -i 's/\r$//' run-tests.sh && npm run build && mkdir -p /artifacts && chown -R pwuser:pwuser /app /artifacts
USER pwuser
ENTRYPOINT ["sh", "/app/run-tests.sh"]
