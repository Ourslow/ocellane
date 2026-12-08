FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    iptables \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY autoblock.py .

EXPOSE 5001

# Serveur WSGI de production. Un seul worker : l'etat des blocs (expiration, limite de
# debit) est en memoire ; les threads servent les webhooks concurrents.
CMD ["sh", "-c", "exec gunicorn --workers 1 --threads 4 --bind 0.0.0.0:${WEBHOOK_PORT:-5001} --access-logfile - autoblock:app"]
