# Lab-only runtime, reusing the existing KSIP development image layers.
FROM ksip-dev:0.2.2
COPY --chmod=755 ksip /usr/local/bin/ksip
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/ksip"]