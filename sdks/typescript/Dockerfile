FROM node:22.14.0-alpine3.21@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944
WORKDIR /opt/ksip
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts && npm rebuild esbuild
COPY compile.sh /usr/local/bin/ksip-typescript-compile
RUN sed -i 's/\r$//' /usr/local/bin/ksip-typescript-compile
ENTRYPOINT ["sh", "/usr/local/bin/ksip-typescript-compile"]
