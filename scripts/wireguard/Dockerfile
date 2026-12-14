FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY pair.go ./
RUN go mod init example.invalid/pr0tect/lab \
    && go get golang.zx2c4.com/wireguard/tun/netstack@v0.0.0-20250521234502-f333402bd9cb \
    && go mod verify && CGO_ENABLED=0 go build -trimpath -o /pair pair.go
FROM python:3.12-slim-bookworm
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 GOMAXPROCS=2
WORKDIR /lab
COPY --from=build /pair /lab/pair
COPY pr0tect/ pr0tect/
COPY run.py ./
USER 65532:65532
CMD ["python","run.py"]
