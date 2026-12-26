FROM andrius/asterisk:20.22.0_debian-trixie-amd64@sha256:f7a56d5fb95f5b3438654e538c975eac4228a58c95bc5195eda0970b01e2106d
COPY p1-pjsip.conf /etc/asterisk/pjsip.conf
COPY p1-extensions.conf /etc/asterisk/extensions.conf
COPY p1-rtp.conf /etc/asterisk/rtp.conf
USER 1000:1000
ENTRYPOINT ["/usr/sbin/asterisk"]
CMD ["-f", "-n"]