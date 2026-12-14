FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
WORKDIR /opt/pr0tect
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --only-binary=:all: --disable-pip-version-check -r requirements.txt
COPY pr0tect/ ./pr0tect/
COPY examples/ ./examples/
RUN mkdir -p /var/lib/pr0tect/private && chmod 0700 /var/lib/pr0tect/private && chown 65532:65532 /var/lib/pr0tect/private
USER 65532:65532
ENTRYPOINT ["python", "-m", "pr0tect"]
CMD ["gateway-demo"]
