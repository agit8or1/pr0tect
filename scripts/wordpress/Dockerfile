FROM python:3.12-slim-bookworm
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    mariadb-server-core mariadb-client-core php-cli php-mysql php-gd php-mbstring php-xml \
    && rm -rf /var/lib/apt/lists/*
COPY --from=wordpress:6.8.3-php8.3-apache /usr/src/wordpress/ /srv/wp/
RUN rm -rf /srv/wp/wp-content/plugins && mkdir /srv/wp/wp-content/plugins \
    && ln -s /tmp/uploads /srv/wp/wp-content/uploads
RUN echo "fixture:x:65532:65532:fixture:/tmp:/bin/false" >> /etc/passwd
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /lab
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --only-binary=:all: -r requirements.txt
COPY pr0tect/ pr0tect/
COPY examples/ examples/
COPY wp-config.php /srv/wp/
COPY run.py install.php lab_support.py ./
USER 65532:65532
CMD ["python","run.py"]
