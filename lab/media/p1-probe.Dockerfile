FROM ksip-dev:0.2.2
COPY p1-probe.py /lab/probe.py
COPY p1-capture.py /lab/capture.py
USER 10001:10001
ENTRYPOINT ["python3", "/lab/probe.py"]