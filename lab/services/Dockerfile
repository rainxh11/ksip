FROM rust:1.99.1-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-psycopg2=2.9.10-1+b1 python3-pymysql=1.1.1-2 \
    sip-tester=1:3.7.3-2 tcpdump=4.99.5-2 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /lab
COPY lab/services /lab
