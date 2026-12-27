FROM ksip:benchmark-kamailio
USER root
COPY .packages/*.deb /tmp/ksip-packages/
RUN dpkg -i /tmp/ksip-packages/*.deb && rm -rf /tmp/ksip-packages
USER 65534:65534
WORKDIR /tmp
ENTRYPOINT ["python3", "-Bu"]
