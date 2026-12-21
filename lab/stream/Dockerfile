FROM rust:1.99.1-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07
RUN apt-get update && apt-get install -y --no-install-recommends sip-tester=1:3.7.3-2 openssl=3.5.7-1~deb13u3 python3 && rm -rf /var/lib/apt/lists/*
RUN test "$(uname -m)" = x86_64 \
 && curl -fsSL https://github.com/SIPp/sipp/releases/download/v3.7.9/sipp -o /tmp/sipp \
 && echo '1f1ff8f69d7e840d74e0388289836b309b2c167be6c45cdd74f078811d03142e  /tmp/sipp' | sha256sum -c - \
 && install /tmp/sipp /usr/local/bin/sipp-new \
 && rm /tmp/sipp
WORKDIR /lab
COPY lab/stream /fixtures
