FROM python:3.13-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap tcpdump iproute2 iputils-ping \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir "scapy==2.8.0"
COPY lab /lab
COPY nids /app/nids
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /lab
CMD ["sleep", "infinity"]
