> Guide complet : architecture, installation pas à pas, exploitation, détection, troubleshooting. La page d'accueil du dépôt est le [README](../README.md).
>
> Les fonctions de l'édition Pro citées ici (assistant IA, rapports PDF planifiés, conformité multi-référentiels, ITSM, comptes et rôles) demandent l'extension Pro : [edition-pro.md](edition-pro.md).

<div align="center">

<img src="../brand/logo.svg" alt="Ocellane" width="330">

**Observabilité réseau et détection, sur site.**

*Sonde NPM + NDR open-source : flux, temps de réponse, santé TCP, SLA, trois moteurs de détection et une IA locale, dans un seul portail, sur votre réseau.*

---

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blueviolet.svg?style=for-the-badge)](../LICENSE)
[![Docker](https://img.shields.io/badge/Docker_Compose-24_services-2496ED.svg?style=for-the-badge&logo=docker&logoColor=white)](../docker-compose.yml)

---

[![Zeek](https://img.shields.io/badge/Zeek-6.2-E07B39.svg?style=flat-square)](https://zeek.org)
[![Snort](https://img.shields.io/badge/Snort-3.3.5-CC1111.svg?style=flat-square)](https://snort.org)
[![Suricata](https://img.shields.io/badge/Suricata-7.0-EF7D00.svg?style=flat-square)](https://suricata.io)
[![Elasticsearch](https://img.shields.io/badge/Elasticsearch-8.13-005571.svg?style=flat-square&logo=elasticsearch)](https://elastic.co)
[![Grafana](https://img.shields.io/badge/Grafana-10.4-F46800.svg?style=flat-square&logo=grafana&logoColor=white)](https://grafana.com)
[![Prometheus](https://img.shields.io/badge/Prometheus-2.51-E6522C.svg?style=flat-square&logo=prometheus&logoColor=white)](https://prometheus.io)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB.svg?style=flat-square&logo=python&logoColor=white)](https://python.org)

---

<table>
<tr>
<td align="center" width="33%"><a href="https://zeek.org"><img src="logos/zeek.webp" height="60" alt="Zeek"/></a></td>
<td align="center" width="33%"><a href="https://snort.org"><img src="logos/snort.png" height="60" alt="Snort"/></a></td>
<td align="center" width="33%"><a href="https://suricata.io"><img src="logos/suricata.png" height="60" alt="Suricata"/></a></td>
</tr>
</table>

</div>

---

## Fonctionnalités

| | Fonctionnalité | Détail |
|---|---|---|
| 🔍 | **3 moteurs IDS en parallèle** | Zeek 6.2 · Snort 3.3.5 · Suricata 7 — même trafic, 3 perspectives |
| 🧠 | **Détection comportementale** | beaconing C2, connexions longues, DNS tunneling |
| 🚫 | **Réponse automatique** | AutoBlock webhook → iptables (déclenché par Grafana) |
| 🌐 | **Threat Intelligence** | Zeek Intel Framework — Feodo Tracker + URLhaus (auto-update) |
| 📊 | **13 dashboards Grafana** | Réseau, DNS, HTTP/TLS, JA3/HASSH, MITRE ATT&CK, Beacon, VM health, SNMP interfaces, Capacity planning |
| 🖥️ | **Portail web Flask** | Alertes · Dashboard RSSI · Flux réseau · Topologie · SLA · Audit · Compliance · Rapport PDF · IA locale |
| 📋 | **Conformité réglementaire** | NIS2 · NIST CSF 2.0 · ANSSI · ISO 27001 — matrices couvert/partiel |
| 🤖 | **IA locale on-prem** | Explication des alertes via Ollama/Mistral — zéro fuite de données |
| 🔐 | **Fingerprinting TLS/SSH** | JA3 · JA3S · HASSH via Zeek |
| ⚡ | **Métriques système** | Prometheus + node-exporter — CPU, RAM, disque, réseau |
| 🕸️ | **Graphe IOC interactif** | Page /graph — D3.js force-directed, zoom/pan, clic nœud, 5 types colorés |
| 🔎 | **Enrichissement IOC** | Réputation IP AbuseIPDB + ipinfo.io — score composite multi-sources, cache local |
| 🌊 | **Analyse NetFlow / IPFIX / sFlow** | GoFlow2 collector → ES `netflow-*` — top talkers, top flux applicatifs |
| 🖧 | **Supervision interfaces SNMP** | SNMP exporter + IF-MIB — débit, saturation, statut opérationnel |
| 🗺️ | **Topologie réseau** | Découverte SNMP LLDP-MIB + ARP Zeek → D3.js force-directed (routeurs, switchs, firewalls, hôtes) |
| 📈 | **Capacity planning** | `predict_linear` Prometheus — jours avant saturation par interface (rouge < 7j) |
| 📞 | **Qualité VoIP** | Zeek SIP/RTP + MOS E-model G.107 — classification Excellent/Good/Fair/Poor/Bad |
| 📏 | **Compliance SLA** | Page /sla — taux de conformité HTTP/DNS/RTT sur 7j, Business Hours vs Off-hours |
| 🎟️ | **Intégration ITSM** | Sync automatique → ServiceNow (INC) ou JIRA (NOC) via n8n |
| 🎫 | **Ticketing automatique** | n8n → YAML ticket créé automatiquement sur alerte critique ES |
| 📅 | **Rapport hebdomadaire** | n8n cron lundi 08h00 → agrège 7j d'alertes ES → Teams Adaptive Card |
| ⚙️ | **Health check 24 services** | `make health` — rapport coloré ✓/⚠/✗, exit code CI, mode JSON |
| 📡 | **Sondes actives (Blackbox)** | HTTP · ICMP · TCP · DNS mesurés *depuis* la sonde — disponibilité et latence même sans trafic, SLA actifs sur `/sla`, triage de la home |
| 💾 | **Full packet capture (Arkime)** | Sessions indexées dans l'ES existant, PCAP complet sur disque, extraction à la demande — le « point d'écoute » matérialisé |
| 🧭 | **Inventaire / IPAM (NetBox)** | IP → device, site, VLAN, rôle, tenant sur le pivot `/ip/<ip>` ; import des préfixes en hostgroups |
| 🥧 | **Visibilité applicative nDPI (ntopng)** | 300+ protocoles en temps réel — complète et valide le dictionnaire applicatif SNI |
| 🔎 | **Exploration des logs (Kibana)** | Discover sur `zeek-*` / `suricata-*` / `snort-*` : recherche libre, pivot sur les champs |
| 🗂️ | **Hostgroups** | Import CSV ou préfixes NetBox, dashboards réutilisables par device/groupe |
| 🧩 | **Analyse PCAP conversations** | Conversations TCP par point d'écoute — octets, durée, handshake rating, retransmissions, QoS/VLAN |
| 📄 | **Rapports planifiables** | Génération PDF à la demande + exports CSV, historique consultable sur `/reports` |
| 🏷️ | **Dictionnaire applicatif SNI** | Classification du trafic TLS par application métier (SNI → M365, Salesforce, Slack...) — expérience applicative dérivée du réseau, sans agent poste client |
| 🪟 | **Ratio zero-window TCP** | Indicateur de congestion applicative (`conn.log.history`), ratio global + top IPs par device/hostgroup |

---

## Les 3 moteurs

<table>
<tr>
<td align="center" width="33%">

### 🔍 Zeek 6.2
**Analyse protocolaire**

Logs JSON natifs (conn, dns, http, ssl, ssh)  
JA3 / HASSH fingerprinting  
Scripts custom : port-scan, entropie DNS (Shannon)  
Intel Framework : watchlists IP + domaines  
Logs intel.log + notice.log → Filebeat

</td>
<td align="center" width="33%">

### 🛡️ Snort 3.3.5
**IDS par signatures**

Build from source (libdaq + tcmalloc)  
17 règles custom SID 1000001–1000017  
Métadonnées MITRE ATT&CK intégrées  
detection_filter anti-flood  
alert_json → Filebeat → ES

</td>
<td align="center" width="33%">

### ⚡ Suricata 7
**IDS + NSM**

Emerging Threats Open (suricata-update auto)  
EVE JSON + Community ID  
Threading multi-cœur (af-packet)  
Auto-reload règles via SIGUSR2 quotidien  
SID custom 2000001–2000999

</td>
</tr>
</table>

---

## Architecture

```mermaid
flowchart TD
    A["🌐 Trafic réseau\nSPAN / PCAP"] --> B

    subgraph SENSORS ["Moteurs d'analyse (en parallèle)"]
        B["🔍 Zeek 6.2\nProto · JA3/HASSH · Intel"]
        C["🛡️ Snort 3.3.5\nSigs · MITRE · custom"]
        D["⚡ Suricata 7\nET Open · EVE JSON · CID"]
    end

    A --> C
    A --> D

    B --> E
    C --> E
    D --> E

    E["📦 Filebeat 8.13\nCollecte unifiée"] --> F

    subgraph NPM ["NPM — Flux & Interfaces"]
        NF["🌊 GoFlow2\nNetFlow · IPFIX · sFlow → netflow-*"]
        SN["🖧 SNMP Exporter :9116\nIF-MIB · ifHCOctets · ifOperStatus"]
    end

    NF --> E
    SN --> K

    subgraph STORAGE ["Stockage"]
        F["🗄️ Elasticsearch 8.13\nzeek-* · snort-* · suricata-* · netflow-*"]
        G["🔭 beacon-detect\nocellane-beacons-*"]
        H["🚫 autoblock\nocellane-autoblock-*"]
    end

    G --> F
    H --> F

    F --> I
    F --> J

    subgraph VIZ ["Visualisation & Alertes"]
        I["📊 Grafana 10.4\n13 dashboards · Alertes"]
        J["🖥️ Portail Flask :5050\nDashboard · Flows · Topology · SLA · IA"]
        K["📈 Prometheus\n+ node-exporter · Capacity planning"]
    end

    K --> I
    I -->|"webhook alerte"| H
```

---

## Pipeline de données

```
Trafic réseau (SPAN / PCAP)
        │
    ┌───┼───┐
    ▼   ▼   ▼
  Zeek Snort Suricata        ← 3 moteurs, même interface
  JSON  JSON  EVE JSON
    └───┬───┘
        ▼
    Filebeat                  ← collecte unifiée
        ▼
 Elasticsearch                ← zeek-*  snort-*  suricata-*
        ▼
 Grafana  +  Portail Flask    ← dashboards + IA locale + PDF
```

---

## Portail web

Le portail Flask (`:5050`) centralise toutes les données en une interface unifiée, organisée en trois sections **Observabilité · Sécurité · Rapports** (+ une section repliée *Projet & infra*), avec thème clair/sombre, filtre global par hostgroup, palette de commandes `Ctrl+K` et menu contextuel clic droit (pivot IP / domaine / signature) :

| Page | Description |
|------|-------------|
| `/` | **Home observabilité** — KPIs trafic 24 h / RTT / ART / zero-windows / services, volume réseau, top talkers, temps de réponse Network-Server-App, alertes récentes, points d'écoute PCAP |
| `/custom-dashboard` | Tableau de bord personnalisable — widgets réordonnables par glisser-déposer, auto-refresh |
| `/flows` | Flux réseau (GoFlow2/NetFlow, fallback Zeek), ART applicatif, santé TCP (RTT, retransmissions, ratio zero-window), top apps par catégorie |
| `/applications` · `/app-map` | Dictionnaire applicatif SNI (Network Experience Monitoring), score de santé composite · carte des dépendances applicatives |
| `/pcap-analysis` | Analyse tshark par conversation TCP (handshake, retransmissions, fenêtre, QoS/VLAN, timeline zoomable) + narration IA — notion de *point d'écoute* |
| `/topology` | Carte réseau L2/L3 D3.js force-directed — routeurs, switchs, firewalls, hôtes |
| `/hostgroups` | Import CSV (plages, CIDR, groupes imbriqués) → filtre global + dashboard par groupe |
| `/ip/<ip>` | Pivot device : mêmes widgets de performance qu'un hostgroup ou que la home |
| `/sla` · `/thresholds` | Compliance SLA HTTP/DNS/RTT (passif) + SLA actifs Blackbox, Business Hours vs Off-hours · alertes sur franchissement de seuil (métrique, portée, opérateur) |
| `/alerts` | Alertes en temps réel (flux SSE), sparklines, filtres moteur/sévérité ; loupe « Preuves » sur chaque alerte (flux, journaux liés, paire d'hôtes ± 5 min, PCAP) |
| `/inventory` | Équipements internes vus passivement (DHCP, services rendus, logiciels, premier et dernier vu) et score par hôte expliqué ; export CSV |
| `/incidents` · `/zeek` · `/geomap` | Fenêtres d'incidents 5 min + chaîne d'attaque MITRE · weird/files/x509 Zeek · carte GeoIP des menaces |
| `/graph` | Graphe IOC D3.js interactif — IPs, règles, TTPs, enrichissement AbuseIPDB |
| `/audit` | Constats priorisés, score de posture /100, hygiène TLS/certificats, inventaire logiciel passif |
| `/exec` | Dashboard RSSI / direction — KPIs exécutifs, score IOC composite, escalade n8n |
| `/report` · `/reports` | Rapport exécutif HTML imprimable · génération PDF (wkhtmltopdf) à la demande + historique |
| `/status` · `/compliance` | Santé des 24 services + sondes actives + LLMOps · matrices NIS2/NIST/ANSSI/ISO |
| `✨ IA` | Explication des alertes et des conversations TCP via **Ollama/Mistral** — 100% on-prem, zéro fuite de données |

> Interface disponible en **FR / EN** (switch côté client, localStorage).
> Design system unique dans `portal/static/css/style.css` (thème « SOC Console » sombre + variante claire, tokens → composants), assets vendorés dans `portal/static/vendor/` — **aucun CDN**, fonctionne en labo isolé.
> Côté serveur : cache TTL sur les agrégations Elasticsearch, requêtes fusionnées (ART, TCP, SLA en une seule recherche), appels indépendants parallélisés, cache négatif Proxmox.

---

## Observabilité complémentaire

Cinq services choisis pour combler un **trou** de la stack de base, pas pour la longueur de la liste. Tous sont liés à `localhost`, actifs selon le [profil de déploiement](#profils-de-déploiement) (`lab`, ou options de `full` ; Blackbox est dans tous les profils), démarrables à la main (`make observability`) et intégrés au portail (health check `/status`, liens contextuels, données enrichies).

| Service | Le trou qu'il comble | Où ça se voit dans le portail |
|---|---|---|
| **Blackbox exporter** `:9115` | Ocellane est **passif** : Zeek ne voit que le trafic qui existe. Blackbox mesure disponibilité et latence *depuis la sonde* (HTTP, ICMP, TCP, DNS). | `/sla` → « SLA actifs », `/status` → sondes, triage de la home (sonde KO = critique). Cibles dans `prometheus/blackbox-targets.yml` (rechargé à chaud). |
| **Arkime** `:8005` | Pas de **PCAP complet** interrogeable : l'analyse tshark porte sur des fichiers déposés. Arkime capture en continu et indexe les sessions dans l'ES existant. | Bouton « Arkime » sur `/pcap-analysis`, « PCAP » sur `/ip/<ip>` (sessions filtrées sur l'adresse). Premier lancement : `make arkime-init`. Sans login en labo (viewer lié à `127.0.0.1`) ; en prod `ARKIME_AUTH_MODE=form` derrière le reverse-proxy HTTPS (compte initial `admin`/`admin`). |
| **NetBox** `:8000` | Des adresses **nues** : rien ne dit qui est 10.0.3.14. NetBox est la source de vérité inventaire/IPAM. | `/ip/<ip>` → carte « Contexte NetBox » (device, site, VLAN, rôle, tenant) ; `/hostgroups` → « Importer depuis NetBox » (un groupe par préfixe). Token API v2 dans `.env` (`NETBOX_TOKEN_KEY` + `NETBOX_TOKEN`). |
| **ntopng** `:3001` | Classification applicative limitée au SNI. nDPI reconnaît 300+ protocoles en temps réel. | Bouton « ntopng » sur `/flows`. Capture sur `IFACE` (mode `host`), Redis embarqué dans l'image. |
| **Kibana** `:5601` | Grafana est fait pour les dashboards, pas pour **fouiller** un log. | Bouton « Kibana » sur `/zeek` (Discover sur la data view Zeek) et sur `/ip/<ip>` (logs Zeek filtrés sur l'adresse). `make kibana-setup` crée les data views (zeek, suricata, snort, netflow, beacons, arkime). Même version qu'Elasticsearch (8.13). |

```bash
# 1. Secrets dans .env (voir .env.example : ARKIME_PASSWORD_SECRET, NETBOX_* dont NETBOX_API_TOKEN_PEPPER,
#    NETBOX_TOKEN_KEY + NETBOX_TOKEN). Le portail lit ce même .env (en plus de portal/.env).
# 2. Démarrer les services complémentaires
make observability
# 3. Arkime uniquement, une fois : index ES + utilisateur admin (make arkime-reset pour repartir de zéro)
make arkime-init
# 4. Kibana : data views des index Ocellane (Discover prêt à l'emploi)
make kibana-setup
# 5. Optionnel — données de démo NetBox : site, préfixes, IP nommées → /ip/<ip> et import hostgroups
make demo-netbox
# 6. Vérifier
make health
```

> **Machine ≤ 8 Go** : la stack complète (ES + Kibana + NetBox + Arkime) est serrée — préférer le profil `lite` ou `full`, sinon mettre `ES_HEAP=-Xms1g -Xmx1g` dans `.env` avant `make start`.

> **Labo isolé (sans internet)** : exporter les images depuis un poste connecté — `docker save ghcr.io/ourslow/ocellane/{zeek,snort,suricata,beacon-detect,autoblock}:2.2.0 prom/blackbox-exporter:v0.25.0 docker.elastic.co/kibana/kibana:8.13.0 ntop/ntopng:latest redis:7-alpine ghcr.io/arkime/arkime/arkime:v6-latest netboxcommunity/netbox:v4.7-5.1.1 postgres:16-alpine | gzip > ocellane-observability.tar.gz` puis `docker load` sur la VM. Arkime télécharge ses fichiers OUI/GeoIP au démarrage (`--update-geo`) : en air-gap, copier `oui.txt` et `ipv4-address-space.csv` dans le volume `arkime-etc`.

> **Étape suivante (architecture)** : quand la stack aura une dizaine de sources, un **OpenTelemetry Collector** comme point d'entrée unique (receivers syslog/SNMP/NetFlow → processors d'enrichissement hostgroup/site → exporters ES/Prometheus) évitera de dupliquer parsing et enrichissement dans chaque pipeline. Ce n'est pas un prérequis pour les services ci-dessus.

---

## Accès unifié HTTPS (reverse proxy)

En labo, chaque outil a son port, la plupart liés à `localhost`. Chez un client, un seul point d'entrée : **Caddy** sur `:443`, TLS, et **une seule authentification** — la session du portail vaut pour tous les outils (profil compose `proxy`, rien ne change tant qu'il n'est pas activé).

| URL | Service | Authentification |
|---|---|---|
| `https://<sonde>/` | Portail | login du portail |
| `https://<sonde>/grafana/` | Grafana | session portail → connecté automatiquement (auth proxy : administrateurs Ocellane = `admin`, autres comptes créés en lecteurs) |
| `https://<sonde>/kibana/` · `/arkime/` · `/ntopng/` | Kibana · Arkime · ntopng | session portail — les outils restent en mode « sans login », joignables uniquement par ici |
| `https://<sonde>/netbox/` | NetBox | session portail, puis login NetBox (ses droits comptent) |

```bash
# .env — bloc « POINT D'ENTRÉE HTTPS UNIQUE » (voir .env.example)
COMPOSE_PROFILES=proxy                 # proxy,ia pour l'édition IA
OCELLANE_PUBLIC_URL=https://192.168.1.10   # telle que tapée dans le navigateur (ou https://sonde.pme.lan)
OCELLANE_TLS=internal                  # CA locale Caddy (défaut) | admin@pme.fr (Let's Encrypt) | /certs/cert.pem /certs/key.pem
ARKIME_WEB_BASE_PATH=/arkime/
OCELLANE_NETBOX_URL=http://localhost:8000/netbox

make start && make portal              # le portail lit OCELLANE_PUBLIC_URL : X-Forwarded-*, cookie Secure, liens /grafana/…
make proxy-ca                          # exporte la CA locale (ocellane-ca.crt) à importer sur les postes
```

**Comptes et rôles.** Le portail gère des comptes nominatifs (page *Comptes et rôles*, réservée aux administrateurs) avec trois rôles : **Lecture** (toutes les pages, aucune action), **Opérateur** (seuils, hostgroups, rapports, disposition, actions VM) et **Administrateur** (tout, plus la gestion des comptes). Le couple `PORTAL_USERNAME` / `PORTAL_PASSWORD` du `.env` reste un administrateur d'amorçage tant que `PORTAL_PASSWORD` est renseigné. Mots de passe hachés (scrypt) dans `portal/data/users.json`, journal des connexions et des actions d'administration dans `portal/data/auth.log` (affiché sur la page), les deux inclus dans `make backup`. Une session dont le compte est désactivé ou supprimé est invalidée à la requête suivante.

Mécanique dans [`caddy/Caddyfile`](../caddy/Caddyfile) : avant de servir un outil, Caddy interroge `/auth/check` sur le portail ; sans session, redirection vers la page de connexion puis retour à l'URL demandée. TLS `internal` = certificat signé par une CA que Caddy génère (avertissement navigateur tant qu'elle n'est pas importée) ; Let's Encrypt exige un nom DNS public joignable sur 80/443 ; un certificat d'entreprise se dépose dans `caddy/certs/`. En 2 VMs, Caddy tourne sur la VM Data (`docker-compose.data.yml`) et joint Arkime/ntopng via `OCELLANE_UPSTREAM_*`.

### Serveur MCP : brancher une IA sur la sonde

Le service `ocellane-mcp` expose aux modèles d'IA (Claude, Ollama, n8n…) douze outils en **lecture seule** sur les données de la sonde : vue d'ensemble, alertes regroupées par signature, enquête sur une IP, corrélation Zeek / Suricata / Snort par Community ID, DNS et DGA, certificats TLS, temps de réponse applicatifs, SLA, incidents, santé. Chaque réponse est un agrégat de 4 Ko au plus, jamais des logs bruts. Accès en `https://<sonde>/mcp` avec un jeton (`make mcp-token`) ou en stdio via SSH ; pseudonymisation des IP internes avec `MCP_REDACT=internal` avant de brancher un modèle hors site. Détails : [`docs/mcp.md`](mcp.md).

---

## Quickstart

### Prérequis

- VM **Ubuntu 22.04 / 24.04 LTS** — recommandé : 6 vCPU · 8 Go RAM · 60 Go disque
- **Docker & Docker Compose v2** (installés par `install.sh` s'ils manquent)
- Hyperviseur : Proxmox VE (recommandé) · VMware ESXi · VirtualBox

### Installation en une commande

```bash
git clone https://github.com/Ourslow/ocellane.git && cd ocellane
./install.sh                                    # profil lite (pilote PME), édition Core, accès direct par port
./install.sh --profile full                     # complet : + Kibana, n8n (options : --with snort,netbox…)
./install.sh --profile lab                      # labo / formation : les 24 services, IA comprise
./install.sh --public-url https://192.168.1.10  # + point d'entrée HTTPS unique (profil proxy)
./install.sh --ia                               # + assistant IA local (Ollama, 4-5 Go de RAM en plus)
```

### Profils de déploiement

Trois profils fixent ce qui démarre ([`docs/profils.md`](profils.md)) :

| Profil | Pour qui | Contenu | RAM à vide | VM conseillée |
|---|---|---|---|---|
| **lite** (défaut) | pilote PME | Zeek, Suricata, GoFlow2, Filebeat, Elasticsearch, Grafana, Prometheus, Blackbox, beacon-detect, portail (+ Caddy) | ≈ 4 Go | 8 Go |
| **full** | client en production | lite + Kibana + n8n ; options `--with snort,arkime,ntopng,netbox,blocking,ia` | ≈ 5 Go + options | 8 à 12 Go |
| **lab** | labo, formation, démo | tout (Snort, Arkime, ntopng, NetBox, CrowdSec + AutoBlock, Ollama) | ≈ 8,5 Go (13 avec l'IA) | 16 Go |

RAM mesurée sans trafic le 08/12/2026, moteurs estimés : à confirmer sur le premier pilote.
Changer de profil sur une sonde installée : `make profile P=lite` (ou `P=full WITH=snort`) —
les conteneurs hors profil sont arrêtés, leurs volumes conservés. `make profile` seul affiche
le profil actif ; `make health` ne contrôle que ses services. Une installation antérieure aux
profils passe en `lab` au premier `make start`, `install.sh` ou `upgrade.sh`, sans rien couper.

Les cinq images construites par le projet (Zeek, Snort, Suricata, beacon-detect, AutoBlock) sont publiées sur GHCR (`ghcr.io/ourslow/ocellane/<service>:<version>`) : l'installation les tire au lieu de les compiler (≈ 3 min au lieu de 10-15) ; sans accès à GHCR, elle les reconstruit en local. `OCELLANE_IMAGE_TAG` dans `.env` fixe la version.

`install.sh` installe Docker si besoin, règle `vm.max_map_count`, crée `.env` et `portal/.env` avec des **secrets générés** (jamais écrasés ensuite), détecte l'interface de capture, prépare `portal/.venv`, démarre la stack, initialise Elasticsearch / NetFlow / Kibana / Arkime, installe le portail en service systemd et lance `make health`. Il affiche les identifiants à la fin ; relançable sans risque. Les étapes manuelles ci-dessous restent valables pour comprendre ce qu'il fait.

### 1. Installer Docker

```bash
sudo apt update && sudo apt upgrade -y
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER && exit
```

### 2. Cloner le dépôt

```bash
git clone https://github.com/Ourslow/ocellane.git
cd ocellane
```

### 3. Configurer l'environnement

```bash
cp .env.example .env
nano .env
```

Variables essentielles :

```bash
COMPOSE_PROFILES=ia                            # Édition : vide = Core (sans IA), ia = assistant Ollama
OLLAMA_URL=http://localhost:11434              # Édition IA : vide = fonctions ✨ masquées dans le portail
IFACE=ens18                                    # Interface de capture (ip a)
SNORT_MONITORED_SERVER=192.168.1.10            # IP serveur à surveiller
GRAFANA_ADMIN_PASSWORD=MonMotDePasse!          # Ne pas laisser "changeme"
AUTOBLOCK_DRY_RUN=true                         # Laisser true pour commencer
SLACK_WEBHOOK_URL=                             # Optionnel
```

> **Deux éditions, un seul dépôt.** *Core* : `COMPOSE_PROFILES` et `OLLAMA_URL` vides — le conteneur Ollama n'est jamais lancé, le portail masque l'explication d'alertes, la narration PCAP, et le résumé exécutif. *IA* : `COMPOSE_PROFILES=ia` + `OLLAMA_URL` + `make llm-pull` une fois (prévoir 4-5 Go de RAM de plus avec Mistral). Passer de l'une à l'autre ne touche à aucune donnée.

> **Community / Pro.** L'édition Pro (assistant IA, rapports planifiables, conformité, ITSM, comptes et rôles, support) s'active par une licence signée, vérifiée **hors ligne** depuis la page *Licence* du portail — aucun appel sortant. `LICENSE_ENFORCE=false` par défaut : pendant la phase de validation, tout reste disponible et la licence est seulement affichée. Émission, renouvellement, rotation des clés : [`docs/licence.md`](licence.md). Le code Pro est un paquet séparé (`ocellane_pro`, dépôt privé `ocellane-pro`, livré avec la licence) que le portail charge s'il est présent — sans lui, le portail est l'édition Community : [`docs/edition-pro.md`](edition-pro.md).

### 4. Permissions Filebeat

```bash
sudo chown root:root filebeat/filebeat.yml
sudo chmod 644 filebeat/filebeat.yml
```

### 5. Lancer le stack

```bash
docker compose up -d
docker compose ps   # 10 conteneurs en profil lite (COMPOSE_PROFILES vide), 22 en lab — docs/profils.md
```

> ⚠️ Le build de **Snort** prend 10-15 min la première fois (compilation depuis les sources).

| Conteneur | Note |
|-----------|------|
| `ocellane-elasticsearch` | Healthy après ~30s |
| `ocellane-snort` | Build long ~15 min (compilation) |
| `ocellane-suricata` | Télécharge ET Open au démarrage |
| `ocellane-beacon-detect` | Analyse toutes les 15 minutes |
| `ocellane-autoblock` | Webhook Grafana sur `:5001` |
| `ocellane-goflow2` | Écoute NetFlow/IPFIX UDP `:2055`, sFlow UDP `:6343` |
| `ocellane-snmp-exporter` | Scrape SNMP sur `:9116` — configurer `SNMP_TARGETS` dans `.env` |

### 6. Accéder aux interfaces

| Interface | URL | Credentials |
|-----------|-----|-------------|
| **Tout, en HTTPS** (profil `proxy`) | `https://<IP_VM>/` puis `/grafana/`, `/kibana/`, `/arkime/`, `/ntopng/`, `/netbox/` | login du portail — voir [Accès unifié HTTPS](#accès-unifié-https-reverse-proxy) |
| **Grafana** | `http://<IP_VM>:3000` | `admin` / `<GRAFANA_ADMIN_PASSWORD>` |
| **Portail Flask** | `http://<IP_VM>:5050` | `admin` / `ocellane` |
| **Elasticsearch** | `http://<IP_VM>:9200` | — |
| **Kibana** · **ntopng** · **Blackbox** | `:5601` · `:3001` · `:9115` (localhost) | — |
| **Arkime** | `http://localhost:8005` | sans login en labo (`ARKIME_AUTH_MODE=form` en prod) |
| **NetBox** | `http://localhost:8000` | `admin` / `<NETBOX_SUPERUSER_PASSWORD>` |

> Parcours de démonstration guidé (10 min, une question client par étape) : [docs/demo-parcours.md](demo-parcours.md).

### 7. Initialiser GeoIP & Threat Intel (optionnel)

```bash
bash setup-geoip.sh     # Pipeline ingest GeoIP Elasticsearch
bash update-intel.sh    # Watchlists Zeek : Feodo Tracker + URLhaus
```

### 8. Tester avec du trafic

```bash
# Simuler 24h de trafic avec scénarios d'attaque
python3 simulate-traffic.py --hours 24 --intensity medium --attack

# Ou rejouer un PCAP sur les 3 moteurs
./replay-pcap.sh pcap/sample.pcap

# Vérifier les index créés
curl "http://localhost:9200/_cat/indices?v&s=index"
```

---

## Exploitation : sauvegarde · restauration · mise à jour

```bash
make backup                 # archive autonome → backups/ocellane-<version>-<date>.tar.gz
make backup-config          # configuration + état du portail seulement (à chaud, secondes)
make restore ARCHIVE=backups/ocellane-2.1.0-20260918-1200.tar.gz
make upgrade                # dernière version taguée (REF=v2.2.0 ou REF=origin/main pour cibler)
make version                # version installée
```

| | Contenu | Méthode |
|---|---|---|
| **Sauvegarde** | `.env`, `portal/.env`, `portal/data/` (hostgroups, seuils, disposition), `reports/`, cibles Blackbox, watchlists Intel, règles locales, `caddy/certs/` ; volumes Grafana, Prometheus, n8n, CrowdSec, Arkime (config), Caddy, NetBox (media) ; base NetBox ; index Elasticsearch | fichiers copiés, volumes archivés par conteneur utilitaire, `pg_dump`, **snapshot ES** (dépôt `fs` sur le volume `es-snapshots`, `path.repo`) |
| **Exclu** | données ES brutes (remplacées par le snapshot), modèle Ollama, cache ntopng, logs des moteurs (déjà dans ES), `arkime/raw` (PCAP — volume dédié à sauvegarder à part) | |
| **Restauration** | dans l'ordre : configuration (anciens `.env` gardés en `.env.bak-<date>`), volumes, NetBox, index ES, puis `setup-es.sh` et redémarrage du portail | `scripts/restore.sh ARCHIVE [--yes] [--config-only]` |
| **Mise à jour** | sauvegarde de la configuration, `git` vers la version cible, dépendances du portail, `pull`/`build`, `up -d`, initialisations idempotentes, portail, health check, liste des commits | aucune donnée touchée ; retour arrière = `git checkout <ancienne version> && docker compose up -d` |

### Rétention des données

La rétention est gérée par Elasticsearch (ILM), sans tâche externe : les index sont journaliers et supprimés à l'âge configuré. Variables dans `.env`, appliquées par `make setup-ilm` (aussi lancé par `install.sh`, `upgrade.sh` et `make setup-es`) ; `make health` affiche la ligne **Rétention ES**.

| Données | Index | Variable | Défaut |
|---|---|---|---|
| Événements Zeek / Snort / Suricata | `zeek-*` `snort-*` `suricata-*` | `ES_RETENTION_DAYS` | 30 j (lecture seule + forcemerge à 2 j) |
| Flux NetFlow / IPFIX / sFlow | `netflow-*` | `ES_RETENTION_NETFLOW_DAYS` | = `ES_RETENTION_DAYS` |
| Détections beacon / blocages AutoBlock | `ocellane-beacons-*` `ocellane-autoblock-*` | `ES_RETENTION_DETECTIONS_DAYS` | 90 j |
| Sessions Arkime | `arkime_sessions3-*` | `make arkime-expire DAYS=30` (cron) | pas de purge automatique |
| PCAP Arkime | volume `arkime-raw` | `ARKIME_FREE_SPACE_G` | les plus anciens effacés sous 10 % d'espace libre |
| Métriques Prometheus | TSDB | `prometheus/prometheus.yml` | 15 j |

Ordre de grandeur mesuré sur le labo : ~2,5 Mo par jour pour 3 800 événements Zeek, ~12 Mo pour 4 100 alertes Suricata — dimensionner le disque avec `du` sur le volume `es-data` après une semaine réelle.

Planifier : `0 2 * * * cd /opt/ocellane && make backup KEEP=7 >> logs/backup.log 2>&1` (cron), et `make backup --out /mnt/nas/ocellane` pour un stockage externe via `scripts/backup.sh --out`.

---

## Détection

<details open>
<summary><strong>🐍 Scripts Zeek custom</strong></summary>
<br/>

| Script | Seuil | Description |
|--------|-------|-------------|
| `port-scan-detect.zeek` | > 50 ports / 60s | Détection reconnaissance réseau |
| `dns-entropy.zeek` | Entropie Shannon > 3.5 | Détection domaines DGA / C2 |

</details>

<details>
<summary><strong>🛡️ Règles Snort custom — MITRE ATT&CK</strong></summary>
<br/>

| SID | Description | ATT&CK |
|-----|-------------|--------|
| 1000001 | ICMP Ping Sweep (10 pings / 60s) | T1595 |
| 1000002 | SSH Brute Force (5 tentatives / 60s) | T1110 |
| 1000003–06 | DNS vers TLD suspects (.xyz, .info, .top, .biz) | T1568 |
| 1000007 | Credentials en clair sur HTTP POST | T1552 |
| 1000008 | Exfiltration potentielle (gros upload) | T1048 |
| 1000009 | Connexion vers port non standard | T1571 |
| 1000010 | User-Agent curl suspect | T1059 |
| 1000011–12 | ICMP Reply flood · SYN Flood HTTP | T1498 |
| 1000013–16 | Accès serveur surveillé (HTTP/HTTPS/SSH/FTP) | T1190 · T1021 |
| 1000017 | Scan de ports vers serveur surveillé | T1046 |

</details>

<details open>
<summary><strong>🎯 Détection comportementale — beacon-detect</strong></summary>
<br/>

| Détection | Logique | Indicateur |
|-----------|---------|------------|
| **Beaconing C2** | Coefficient de variation < 0.25 (intervalles trop réguliers) | `beacon_score` 0–1 |
| **Longues connexions** | Connexion ouverte > 1h (reverse shell, tunnel, exfiltration lente) | `duration_h` |
| **DNS Tunneling** | Sous-domaine > 40 chars OU > 100 requêtes vers même domaine | `subdomain_length` |

</details>

<details>
<summary><strong>📋 Conformité réglementaire</strong></summary>
<br/>

| Référentiel | Couverture | Détail |
|-------------|-----------|--------|
| **NIS2** (Art. 21.2) | ✅ Couvert | Surveillance réseau, détection, réponse aux incidents |
| **NIST CSF 2.0** | ✅ Couvert | Fort sur DE (Detect) et RS (Respond) |
| **ANSSI** | 🟡 Partiel | Hygiène informatique + PA-022 supervision réseau |
| **ISO 27001:2022** | ✅ Couvert | A.8.15 (logs) · A.8.16 (surveillance) · A.8.23 (filtrage) |

</details>

---

## Dashboards Grafana

<details open>
<summary><strong>📊 11 dashboards auto-provisionnés</strong></summary>
<br/>

| Dashboard | Datasource | Contenu |
|-----------|-----------|---------|
| Vue Réseau | Zeek | Connexions, protocoles, top IPs, conn_state |
| Analyse DNS | Zeek | Requêtes, NXDOMAIN, DGA, types, clients |
| HTTP / TLS | Zeek | Méthodes, statuts, versions TLS, hôtes |
| Alertes Sécurité | Zeek | Port scans, DGA, Intel hits, alertes SSL |
| Alertes Snort 3 | Snort | Signatures, priorités, classes, top sources, MITRE |
| Alertes Suricata 7 | Suricata | ET Open, sévérités, catégories, MITRE ATT&CK |
| Corrélation Multi-Moteurs | Mixed | Zeek + Snort + Suricata sur le même axe temporel |
| Santé VM | Prometheus | CPU, RAM, disque, charge système |
| Top Talkers | Zeek | Top IPs/ports par volume, protocoles, bytes |
| JA3 / HASSH | Zeek | Fingerprints TLS (JA3/JA3S) et SSH (HASSH) |
| Beacon Detector | Beacons | Beaconing C2, longues connexions, DNS tunneling |

</details>

---

## Stack technique

<details>
<summary><strong>⚙️ 19 composants — voir le détail</strong></summary>
<br/>

| Composant | Outil | Version |
|-----------|-------|---------|
| Analyse protocolaire | Zeek | 6.2 |
| IDS signatures | Snort | 3.3.5 |
| IDS/NSM | Suricata | 7.0 |
| Détection comportementale | beacon-detect (Python) | — |
| Réponse automatique | autoblock (Flask + iptables) | — |
| Transport | Filebeat | 8.13 |
| Indexation | Elasticsearch | 8.13 |
| Visualisation | Grafana | 10.4 |
| Métriques système | Prometheus + node-exporter | 2.51 / 1.7 |
| **Collecte NetFlow/IPFIX/sFlow** | **GoFlow2** | **latest** |
| **Supervision SNMP interfaces** | **SNMP Exporter (prom/snmp-exporter)** | **latest** |
| Sondes actives HTTP/ICMP/TCP/DNS | Blackbox exporter | 0.25 |
| Full packet capture indexée | Arkime | 6.x |
| Inventaire / IPAM | NetBox (+ PostgreSQL 16, Redis 7) | 4.7 |
| Visibilité applicative nDPI | ntopng (community) | stable |
| Exploration des logs | Kibana | 8.13 |
| Portail web | Flask | 3.x |
| IA locale | Ollama / Mistral | — |
| IPS collaboratif | CrowdSec | latest |
| Automatisation alertes | n8n | 2.x |
| Intégration ITSM (Pro) | `itsm-sync.py` de l'extension Pro (ServiceNow + JIRA) | — |
| Graphe IOC | NetworkX + elasticsearch-py | 3.x / 8.x |
| Orchestration | Docker Compose | v2 |
| OS cible | Ubuntu | 22.04 LTS |

</details>

---

## Structure du projet

<details>
<summary><strong>🗂️ Voir l'arborescence complète</strong></summary>
<br/>

```
ocellane/
├── docker-compose.yml              # Orchestration 24 services
├── .env.example                    # Template de configuration
├── replay-pcap.sh                  # Replay PCAP sur les 3 moteurs
├── simulate-traffic.py             # Simulateur de trafic → Elasticsearch
├── setup-geoip.sh                  # Pipeline ingest GeoIP
├── setup-es.sh                     # Index templates ES + pipeline GeoIP
├── update-intel.sh                 # Mise à jour watchlists Zeek Intel
│
├── zeek/                           # Analyse protocolaire
│   ├── Dockerfile                  # Zeek 6.2 + JA3/HASSH + Community ID
│   ├── local.zeek                  # Config JSON, protocoles, Intel
│   ├── scripts/
│   │   ├── port-scan-detect.zeek
│   │   └── dns-entropy.zeek
│   └── intel/
│       ├── ip_watchlist.dat        # IPs malveillantes (Feodo Tracker)
│       └── domain_watchlist.dat    # Domaines malveillants (URLhaus)
│
├── scripts/
│   ├── security/
│   │   ├── ioc-graph.py            # Graphe IOC NetworkX (IPs·règles·MITRE TTPs)
│   │   ├── ioc-graph-output.json   # Export graphe (nodes + edges)
│   │   └── pcap-tcp-analysis.py    # Analyse conversations TCP (tshark) par point d'écoute
│   └── automation/
│       ├── create-ticket.py        # Création YAML ticket depuis alerte ES (CLI)
│       ├── n8n-alertes-teams.json  # Workflow n8n alertes → Teams
│       ├── n8n-auto-tickets.json   # Workflow n8n alertes critiques → tickets
│       └── deploy-n8n-workflow.sh  # Import auto workflow via API n8n
│
├── snort/                          # IDS signatures MITRE
│   ├── Dockerfile                  # Build from source + libdaq + tcmalloc
│   ├── snort.lua
│   └── local.rules                 # SID 1000001-1000999 + MITRE ATT&CK
│
├── suricata/                       # IDS + NSM
│   ├── Dockerfile                  # suricata-update au démarrage
│   ├── entrypoint.sh
│   ├── suricata.yaml               # EVE JSON, Community ID, af-packet
│   └── local.rules                 # SID 2000001-2000999
│
├── beacon-detect/                  # Détection comportementale
│   ├── Dockerfile
│   └── beacon_detect.py
│
├── autoblock/                      # Réponse automatique
│   ├── Dockerfile
│   └── autoblock.py                # Webhook Flask → iptables
│
├── filebeat/
│   └── filebeat.yml                # 3 sources → zeek-*/snort-*/suricata-*
│
├── elasticsearch/
│   ├── elasticsearch.yml
│   └── pipelines/
│       └── ocellane-geoip.json
│
├── prometheus/
│   └── prometheus.yml
│
├── grafana/
│   ├── provisioning/
│   │   ├── datasources/
│   │   ├── dashboards/
│   │   └── alerting/
│   └── dashboards/                 # 11 fichiers JSON auto-provisionnés
│
└── portal/                         # Portail web Flask
    ├── app.py
    └── ocellane/
        ├── es_client.py             # Requêtes Elasticsearch (alertes, TCP, flows...)
        ├── llm_client.py            # IA locale Ollama/Mistral
        ├── hostgroups.py            # Import CSV, dashboards par groupe
        ├── experience/              # Network Experience Monitoring (sans agent)
        │   ├── app_dictionary.py    # Classification trafic TLS par SNI → app métier
        │   └── app_catalog.json     # Table de correspondance domaine → application
        └── templates/
            ├── alerts.html
            ├── audit.html
            ├── compliance.html
            ├── hostgroups.html
            ├── applications.html
            ├── pcap_analysis.html
            ├── reports.html
            ├── report.html
            └── status.html
```

</details>

---

## Troubleshooting

<details>
<summary><strong>Les capteurs redémarrent en boucle</strong></summary>

Interface réseau incorrecte dans `.env` :

```bash
ip link show          # Lister les interfaces disponibles
# Corriger IFACE= dans .env
docker compose up -d zeek snort suricata
```
</details>

<details>
<summary><strong>Le build Snort échoue</strong></summary>

Connexion internet requise (compilation depuis les sources) :

```bash
docker compose build snort --no-cache
```
</details>

<details>
<summary><strong>Filebeat ne démarre pas — "must be owned by root"</strong></summary>

```bash
sudo chown root:root filebeat/filebeat.yml
sudo chmod 644 filebeat/filebeat.yml
docker compose restart filebeat
```
</details>

<details>
<summary><strong>Les dashboards affichent "No data"</strong></summary>

1. Vérifier la plage horaire Grafana (Last 6h ou Last 24h)
2. Vérifier les index ES :
```bash
curl "http://localhost:9200/_cat/indices?v&s=index"
```
3. Si vide, lancer la simulation :
```bash
python3 simulate-traffic.py --hours 6 --intensity medium --attack
```
</details>

<details>
<summary><strong>AutoBlock ne bloque rien</strong></summary>

C'est le comportement attendu par défaut (`DRY_RUN=true`). Pour activer les vrais blocages :

```bash
# Dans .env
AUTOBLOCK_DRY_RUN=false
docker compose up -d autoblock
```

> ⚠️ Tester d'abord en DRY_RUN — un faux positif peut couper votre accès SSH.
</details>

<details>
<summary><strong>beacon-detect ne détecte rien</strong></summary>

Le service nécessite au minimum 8 connexions entre une même paire src/dst. Générer du trafic C2 synthétique :

```bash
python3 simulate-traffic.py --hours 6 --intensity medium --attack
```
</details>

<details>
<summary><strong>Elasticsearch ou Arkime tué (exit 137) / la machine gèle</strong></summary>

Manque de RAM : la stack complète (profil `lab`, 24 services) demande ≈ 8,5 Go sans IA, 13 Go avec Mistral chargé. Le plus simple est de passer en profil `lite` (≈ 4 Go) : `make profile P=lite`. Sinon, sur une VM ≤ 8 Go :

```bash
# .env
ES_HEAP=-Xms1g -Xmx1g          # heap Elasticsearch réduit (défaut 2 Go)
COMPOSE_PROFILES=              # édition Core : pas d'Ollama
docker compose up -d elasticsearch
```

Sous WSL2, le plafond par défaut est 50 % de la RAM du PC : créer `%USERPROFILE%\.wslconfig` avec `[wsl2]` / `memory=12GB`, puis `wsl --shutdown`.
</details>

<details>
<summary><strong>/status : Elasticsearch « dégradé » (status=yellow) sur un nœud unique</strong></summary>

Des index ont été créés avec 1 réplica impossible à allouer. `make setup-es` pose les templates à 0 réplica ; pour les index déjà existants :

```bash
curl -XPUT localhost:9200/_all/_settings -H 'Content-Type: application/json' -d '{"index":{"number_of_replicas":0}}'
```
</details>

<details>
<summary><strong>Arkime : « Type INIT to continue » ou « Couldn't stat oui file »</strong></summary>

- `db.pl init` détecte une installation existante via les *templates* ES, qui survivent à la suppression des index → `make arkime-reset` (purge index + templates puis init sans prompt). ES 8 refuse `DELETE arkime_*` : la cible supprime index par index.
- `oui.txt` / GeoIP absents : le service démarre avec `--update-geo` (téléchargement au boot). En labo isolé, copier `oui.txt` et `ipv4-address-space.csv` dans le volume `arkime-etc`.
- Login impossible en http : `ARKIME_AUTH_MODE=anonymous` (labo, viewer lié à 127.0.0.1) ; en `form`, le cookie est `Secure` par défaut → `authCookieSecure=false` est déjà posé dans le compose.
</details>

<details>
<summary><strong>NetBox : « Invalid v1 token » / « Invalid v2 token »</strong></summary>

NetBox ≥ 4.6 utilise des tokens API v2 : il faut **les deux** variables `NETBOX_TOKEN_KEY` (12 caractères) et `NETBOX_TOKEN` (40) **et** `NETBOX_API_TOKEN_PEPPER` (≥ 50) — sans pepper, tout token v2 est refusé. Le portail envoie `Authorization: Bearer nbt_<KEY>.<TOKEN>`. Ces variables sont lues au **premier** démarrage (création du superuser) : si elles ont changé, `docker compose down` + suppression des volumes `netbox-*` puis relance. Le portail lit le `.env` racine en plus de `portal/.env`.
</details>

<details>
<summary><strong>Les boutons ✨ ont disparu du portail</strong></summary>

Édition Core active : `OLLAMA_URL` vide dans `.env`. Pour l'édition IA : `./install.sh --ia`, ou à la main `ia` ajouté à `COMPOSE_PROFILES`, `OLLAMA_URL=http://localhost:11434`, `make start`, `make llm-pull`, redémarrer le portail.
</details>

---

## Commandes utiles

<details>
<summary><strong>💻 Aide-mémoire — voir toutes les commandes</strong></summary>
<br/>

```bash
# Stack
docker compose up -d                                              # Démarrer
docker compose ps                                                 # Vérifier les 24 conteneurs
make observability && make kibana-setup && make demo-netbox      # Services complémentaires + data views + démo NetBox
docker compose logs -f beacon-detect                             # Logs d'un service
docker compose build snort --no-cache && docker compose up -d snort  # Rebuild

# Trafic
./replay-pcap.sh pcap/sample.pcap                                # Replay PCAP
python3 simulate-traffic.py --hours 24 --intensity medium --attack   # Simulation
bash update-intel.sh                                             # Mise à jour threat intel

# Elasticsearch
curl "http://localhost:9200/_cat/indices?v&s=index"              # Index créés
curl "http://localhost:9200/ocellane-beacons-*/_search?pretty&size=5"   # Détections beacon
curl "http://localhost:9200/ocellane-autoblock-*/_search?pretty&size=5" # Blocages

# Exploitation
./install.sh --help                                              # Installation en une commande
make backup && ls backups/                                       # Sauvegarde complète
make upgrade                                                     # Mise à jour (dernière version taguée)
make profile                                                     # Profil de déploiement actif (P=lite|full|lab pour changer)

# Qualité (sans stack ni Docker — ce que fait la CI GitHub Actions)
pip install -r portal/requirements.txt pytest ruff
make check                                                       # ruff + pytest (portail, conventions)
```

</details>

---

