FROM python:3.12-slim-bookworm
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    php-cli php-sqlite3 php-gd php-xml php-mbstring php-intl php-zip php-curl php-bcmath \
    chromium chromium-driver libnss3-tools nextcloud-desktop-cmd openssl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=nextcloud:31-apache --chown=65532:65532 /usr/src/nextcloud/ /srv/nc/
RUN rm -rf /srv/nc/config && ln -s /tmp/config /srv/nc/config \
    && echo "fixture:x:65532:65532:fixture:/tmp:/bin/false" >> /etc/passwd
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /lab
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --only-binary=:all: -r requirements.txt
COPY pr0tect/ pr0tect/
COPY examples/ examples/
COPY run.py lab_support.py web_lab.py router.php ./
# The disposable client trust directory is populated with the ephemeral lab CA.
RUN mv /etc/ssl/certs /etc/ssl/build-certs && ln -s /tmp/client-trust /etc/ssl/certs
USER 65532:65532
CMD ["python","run.py"]
