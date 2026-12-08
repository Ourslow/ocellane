# Changelog

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/). Versions : [SemVer](https://semver.org/lang/fr/).

## Non publié

### Ajouté
- **Preuves d'une alerte.** Chaque alerte de la page *Alertes IDS*, Snort compris, ouvre ses preuves : flux Zeek et journaux de la même connexion (DNS, HTTP, TLS, fichiers, notices), alertes des autres moteurs, activité de la paire d'hôtes sur ± 5 min, sessions et PCAP capturés si l'option `arkime` est active. Aussi par API : `/api/evidence`. Voir [Vérifier une alerte](docs/alerts.md#vérifier-une-alerte).

## 2.2.0 — première publication publique

Première version publique de Ocellane Community, issue d'un développement privé.

- Trois moteurs de détection sur le même trafic : Zeek 6.2, Snort 3, Suricata 7 ; NetFlow / IPFIX / sFlow (GoFlow2), sondes actives (Blackbox).
- Portail unifié : flux, temps de réponse applicatif, santé TCP, SLA, seuils, hostgroups, pivot IP, topologie, alertes, incidents, audit, analyse PCAP.
- Elasticsearch, Grafana (dashboards fournis), Kibana, Arkime, ntopng, NetBox, CrowdSec, n8n.
- Installation en une commande, accès HTTPS unique (Caddy) avec authentification unifiée, Content-Security-Policy, santé (`make health`), sauvegarde, restauration, mise à jour, rétention ILM.
- Déploiement sur une VM ou sur deux (capteurs / données) ; images des moteurs publiées sur GHCR.
- Point d'extension pour l'édition Pro (`docs/edition-pro.md`).
