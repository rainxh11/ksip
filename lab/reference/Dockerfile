FROM rust:1.99.1-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07
RUN apt-get update && apt-get install -y --no-install-recommends kamailio=6.0.1-1+deb13u2 && rm -rf /var/lib/apt/lists/*
COPY lab/reference/kamailio.cfg /etc/kamailio/ksip-reference.cfg
USER 65534:65534
ENTRYPOINT ["kamailio", "-DD", "-E", "-f", "/etc/kamailio/ksip-reference.cfg"]
