FROM ksip-homer-sipp:3.7.3 AS traffic
FROM ksip:bench-access-kamailio AS reference
COPY --from=traffic /usr/bin/sipp /usr/bin/sipp
COPY --from=traffic /usr/lib/x86_64-linux-gnu/libgsl.so.28 \
    /usr/lib/x86_64-linux-gnu/libgslcblas.so.0 /usr/lib/x86_64-linux-gnu/libpcap.so.0.8 \
    /usr/lib/x86_64-linux-gnu/libwolfssl.so.42 /usr/lib/x86_64-linux-gnu/libsctp.so.1 \
    /usr/lib/x86_64-linux-gnu/libdbus-1.so.3 /usr/local/lib/
ENV LD_LIBRARY_PATH=/usr/local/lib
RUN sipp -v 2>&1 | grep -q 'SIPp v3.7.3'

FROM ksip:bench-access-native AS router
FROM traffic AS candidate
COPY --from=router /usr/local/bin/ksip /usr/local/bin/ksip
USER 10001:10001
WORKDIR /tmp
ENTRYPOINT ["python3", "-Bu"]
