FROM debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    python3 freerdp2-x11 freerdp2-shadow-x11 xvfb x11-xserver-utils x11-utils python3-pil \
    && rm -rf /var/lib/apt/lists/*
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /lab
COPY pr0tect/ pr0tect/
COPY run.py ./
USER 65532:65532
CMD ["python3","run.py"]
