FROM python:3.12-slim

ARG TARGETARCH

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=3020 \
    DATA_DIR=/app/data

WORKDIR /app

# System utilities for ICMP ping, ARP/LAN discovery, OpenSSL (Tenda AES), and Ookla Speedtest CLI
RUN apt-get update && apt-get install -y --no-install-recommends \
    iputils-ping \
    iproute2 \
    nmap \
    curl \
    ca-certificates \
    openssl \
    && ARCH="${TARGETARCH:-$(dpkg --print-architecture)}" \
    && case "$ARCH" in \
         amd64|x86_64) SPEEDTEST_ARCH="x86_64" ;; \
         arm64|aarch64) SPEEDTEST_ARCH="aarch64" ;; \
         armhf|arm) SPEEDTEST_ARCH="armhf" ;; \
         *) SPEEDTEST_ARCH="x86_64" ;; \
       esac \
    && curl -fsSL "https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-${SPEEDTEST_ARCH}.tgz" -o /tmp/speedtest.tgz \
    && tar -xzf /tmp/speedtest.tgz -C /usr/local/bin speedtest \
    && chmod +x /usr/local/bin/speedtest \
    && rm -rf /tmp/speedtest.tgz /var/lib/apt/lists/*

COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt

COPY app /app/app

RUN mkdir -p /app/data

EXPOSE 3020

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PORT}/api/health" || exit 1

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-3020}"]
