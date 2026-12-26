FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    curl \
    dnsutils \
    iproute2 \
    iptables \
    iputils-ping \
    net-tools \
    nginx \
    nmap \
    openssl \
    python3 \
    python3-cryptography \
    python3-pip \
    strongswan \
    strongswan-swanctl \
    libstrongswan-standard-plugins \
    libstrongswan-extra-plugins \
    tcpdump \
    tshark \
    bsdmainutils \
    git \
    && rm -rf /var/lib/apt/lists/*

# تنزيل testssl.sh (اختياري أثناء البناء أونلاين)
RUN git clone --depth 1 --branch 3.2.1 https://github.com/drwetter/testssl.sh.git /opt/testssl.sh \
    && ln -s /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh \
    || true

WORKDIR /work
CMD ["sleep", "infinity"]
