FROM rust:1.99.1-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07
RUN apt-get update && apt-get install -y --no-install-recommends sip-tester=1:3.7.3-2 tcpdump=4.99.5-2 python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /lab
COPY lab/faults /lab
COPY lab/reference/cancel.xml /lab/cancel.xml
COPY lab/reference/probe.sh /lab/reference-probe.sh
COPY lab/reference/cancel.xml /lab/cancel-observed.xml
COPY lab/reference/cancel_gate.py lab/reference/provisional_gate.py lab/reference/observed_cancel.py /lab/
