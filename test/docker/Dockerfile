FROM kalilinux/kali-rolling

RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        hping3 \
        python3 \
        python3-pip \
        python3-scapy \
        iputils-ping \
        net-tools \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

COPY manual/attacks/ /attacks/
RUN chmod +x /attacks/*.sh

# Keep container running so tests can exec into it
CMD ["sleep", "infinity"]
