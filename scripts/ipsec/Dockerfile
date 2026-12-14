FROM python:3.12-slim-bookworm
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /lab
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --only-binary=:all: -r requirements.txt scapy==2.6.1
COPY pr0tect/ pr0tect/
COPY run.py ./
USER 65532:65532
CMD ["python","run.py"]
