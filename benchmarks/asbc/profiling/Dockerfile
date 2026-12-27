FROM ksip:benchmark-local AS binary
FROM ksip-dev:0.2.2
RUN apt-get update && apt-get install -y --no-install-recommends valgrind=1:3.24.0-3 && rm -rf /var/lib/apt/lists/*
COPY --from=binary /usr/local/bin/ksip /usr/local/bin/ksip
ENTRYPOINT ["valgrind", "--tool=callgrind", "--separate-callers=8", "--callgrind-out-file=/out/callgrind.%p", "/usr/local/bin/ksip"]
