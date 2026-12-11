FROM python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89
RUN apk upgrade --no-cache && apk add --no-cache --virtual .build-deps build-base linux-headers
WORKDIR /app
COPY requirements-detector.txt /app/requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check -r /app/requirements.txt && apk del .build-deps
# shortcut: restore sqlite-libs and Python's sqlite3 module before adding SQLite support.
RUN apk add --no-cache libgomp libstdc++ && apk del .python-rundeps && apk add --no-cache --virtual .python-runtime-deps libbz2 libffi libssl3 xz-libs zlib libgomp libstdc++ ca-certificates-bundle && rm -f /usr/local/lib/python3.12/lib-dynload/_sqlite3.cpython-312-x86_64-linux-musl.so
COPY scripts/offline_detector.py scripts/offline_cmdi_lfi_detector.py /app/scripts/
COPY lab/protection/runtime.py lab/protection/ids.py lab/protection/input_profiles.py /app/lab/protection/
COPY catalog/catalog.json /catalog/catalog.json
COPY catalog/models/http /catalog/models/http
COPY catalog/models/cmdi-path /catalog/models/cmdi-path
COPY catalog/catalog.json /app/catalog/catalog.json
COPY catalog/models/http /app/catalog/models/http
COPY catalog/models/cmdi-path /app/catalog/models/cmdi-path
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/scripts:/app/lab/protection

RUN mkdir /state && chown 65532:65532 /state
USER 65532:65532
EXPOSE 9000
ENTRYPOINT ["python", "-B", "/app/lab/protection/ids.py", "serve-configured-profiles"]
