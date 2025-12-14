FROM python:3.9-alpine

WORKDIR /app

# Gerekli paketler ve WireGuard araçları
RUN apk add --no-cache \
    gcc \
    musl-dev \
    linux-headers \
    python3-dev \
    wireguard-tools \
    iptables \
    ip6tables

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Tüm dosyaları kopyala
COPY . .

CMD ["python", "main.py"]
