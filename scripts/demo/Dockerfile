# SPDX-License-Identifier: AGPL-3.0-or-later
# Image de la démonstration : le portail et les simulateurs, sans moteur de capture.
# Construite depuis la racine du dépôt (voir scripts/demo/docker-compose.demo.yml).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/ocellane

COPY portal/requirements.txt portal/requirements.txt
# networkx et elasticsearch : scripts d'analyse appelés par le portail (graphe et scores IOC)
RUN pip install --no-cache-dir -r portal/requirements.txt "networkx>=3,<4" "elasticsearch>=8,<9"

COPY VERSION simulate-traffic.py ./
COPY portal portal
COPY scripts scripts

RUN useradd --system --home /opt/ocellane ocellane \
 && mkdir -p portal/data && chown -R ocellane portal/data scripts/security scripts/automation
USER ocellane

WORKDIR /opt/ocellane/portal
EXPOSE 5050
CMD ["gunicorn", "-c", "gunicorn.conf.py", "app:app"]
