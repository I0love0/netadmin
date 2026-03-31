FROM python:3.12-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap masscan tshark tcpdump \
    net-tools iputils-ping openssh-client openssl curl wget git unzip \
    whatweb arp-scan netdiscover \
    snmp snmpd mtr-tiny \
    hydra \
    john \
    dnsutils \
    whois \
    arpwatch \
    vnstat \
    p0f \
    dnsrecon \
    perl libnet-ssleay-perl libjson-perl libxml-writer-perl bsdextrautils procps dirb \
    && rm -rf /var/lib/apt/lists/*

# Install nikto from git (not in Debian Bookworm apt)
RUN git clone --depth 1 https://github.com/sullo/nikto /opt/nikto && \
    chmod +x /opt/nikto/program/nikto.pl && \
    ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto

# Install feroxbuster binary (not in Debian Bookworm apt)
RUN curl -sL https://github.com/epi052/feroxbuster/releases/latest/download/x86_64-linux-feroxbuster.zip \
    -o /tmp/ferox.zip && \
    unzip -q /tmp/ferox.zip -d /usr/local/bin/ && \
    chmod +x /usr/local/bin/feroxbuster && \
    rm /tmp/ferox.zip

# Clone testssl.sh
RUN git clone --depth 1 https://github.com/drwetter/testssl.sh /opt/testssl && \
    chmod +x /opt/testssl/testssl.sh

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN chmod +x /app/entrypoint.sh

EXPOSE 8000

ENTRYPOINT ["/app/entrypoint.sh"]
