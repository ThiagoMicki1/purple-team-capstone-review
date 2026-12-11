FROM python:3.12-alpine3.24@sha256:a61cbd76a882645de7f91423329fe43a67eed60d7da24f9e5331414bb3618b20
RUN apk upgrade --no-cache \
 && apk add --no-cache --virtual .python-runtime-keep \
    gdbm libbz2 libffi libnsl libpanelw libtirpc libuuid readline xz-libs \
    krb5-libs krb5-conf keyutils-libs libcom_err libintl libncursesw ncurses-terminfo-base libverto \
 && apk del --no-network .python-rundeps sqlite-libs \
 && rm -rf /usr/local/lib/python3.12/sqlite3 /usr/local/lib/python3.12/lib-dynload/_sqlite3*.so
WORKDIR /app
RUN pip install --no-cache-dir Django==5.2.20 psycopg2-binary==2.9.10
COPY app.py ./
CMD ["python", "app.py"]