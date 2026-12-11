FROM docker.io/library/python@sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177
COPY requirements-detector.txt /tmp/requirements-detector.txt
RUN python -m pip install --disable-pip-version-check --no-cache-dir -r /tmp/requirements-detector.txt
