FROM rust:1.99.1-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07
RUN apt-get update && apt-get install -y --no-install-recommends openssl=3.5.7-1~deb13u3 && rm -rf /var/lib/apt/lists/*
COPY lab/browser/init.sh /init.sh
ENTRYPOINT ["sh", "/init.sh"]
