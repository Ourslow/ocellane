# Profils de déploiement

Ocellane embarque 24 services. Tous ne servent pas dans tous les contextes : un pilote en PME
n'a besoin ni de NetBox, ni d'Arkime, ni de trois moteurs de détection. Trois profils fixent
ce qui démarre.

| Profil | Pour qui | Services | RAM utilisée (mesure à vide) | VM conseillée |
|---|---|---|---|---|
| **lite** | pilote PME, première sonde | 10 conteneurs + portail | ≈ 4 Go | 4 vCPU · 8 Go |
| **full** | client en production | lite + Kibana + n8n, options à la carte | ≈ 5 Go (+ options) | 4 vCPU · 8 à 12 Go |
| **lab** | labo, formation, démo | les 24 services | ≈ 8,5 Go, ≈ 13 Go avec l'IA chargée | 6 vCPU · 16 Go |

`./install.sh` choisit **lite** sur une installation neuve. Une installation antérieure aux
profils passe en **lab** dès que `make start`, `./install.sh` ou `scripts/upgrade.sh` la
voient (`scripts/profile.sh migrate`) : tous ses services continuent de tourner, rien n'est
coupé sans action de votre part. D'ici là, `make health` signale le `.env` à migrer.

## Ce que contient chaque profil

| Service | lite | full | lab | Option (`--with`) | Pourquoi il est coupé en lite |
|---|:-:|:-:|:-:|---|---|
| Zeek | ✓ | ✓ | ✓ | | |
| Suricata | ✓ | ✓ | ✓ | | |
| GoFlow2 (NetFlow / IPFIX / sFlow) | ✓ | ✓ | ✓ | | |
| Filebeat, Elasticsearch | ✓ | ✓ | ✓ | | |
| Grafana, Prometheus, node-exporter | ✓ | ✓ | ✓ | | |
| Blackbox (sondes actives) | ✓ | ✓ | ✓ | | |
| beacon-detect | ✓ | ✓ | ✓ | | |
| yara-scan (analyse Yara des fichiers extraits, [yara.md](yara.md)) | ✓ | ✓ | ✓ | | |
| Portail (systemd) | ✓ | ✓ | ✓ | | |
| Caddy (HTTPS unique) | `--public-url` | `--public-url` | `--public-url` | | |
| Kibana | | ✓ | ✓ | `kibana` | Grafana et le portail suffisent pour un pilote |
| n8n | | ✓ | ✓ | `n8n` | Automatisation, utile une fois l'ITSM branché |
| Snort 3 | | | ✓ | `snort` | Fait doublon avec Suricata sur un pilote |
| Arkime | | | ✓ | `arkime` | Disque (PCAP complet) et RGPD |
| ntopng | | | ✓ | `ntopng` | Le portail classe déjà les applications (SNI) |
| NetBox (+ PostgreSQL, Redis ×2, worker) | | | ✓ | `netbox` | 5 conteneurs, ≈ 1,5 Go ; inutile sans inventaire à importer |
| CrowdSec + AutoBlock | | | ✓ | `blocking` | Un pilote reste en détection, sans blocage |
| Ollama (assistant IA) | | | ✓ | `ia` | 4 à 5 Go de RAM avec Mistral chargé |

Les profils compose sous-jacents : un service sans profil démarre toujours (cœur) ; `full`
active Kibana et n8n ; `lab` active tout sauf Ollama et Caddy ; chaque option porte son
propre nom (`snort`, `arkime`, `ntopng`, `netbox`, `blocking`, `kibana`, `n8n`). Ollama
reste sur le profil `ia` et Caddy sur `proxy`, comme avant.

## Installer avec un profil

```bash
./install.sh                                        # lite
./install.sh --profile full                         # complet
./install.sh --profile full --with snort,netbox     # complet + Snort + NetBox
./install.sh --profile full --with blocking,ia      # complet + CrowdSec/AutoBlock + assistant IA
./install.sh --profile lab                          # tout, IA comprise
./install.sh --profile lite --public-url https://192.168.1.10   # lite derrière Caddy
```

`--with` marche avec tous les profils (`lite --with netbox` est valide). `--ia` reste
disponible et équivaut à `--with ia`.

## Changer de profil sur une sonde installée

```bash
make profile                         # profil actif, services actifs et coupés
make profile P=lite                  # passe en lite, démarre le profil, arrête le reste
make profile P=full WITH=snort       # complet + Snort
```

`make profile P=…` appelle `scripts/profile.sh set`, puis `docker compose up -d` et
`scripts/profile.sh prune`. Les conteneurs hors profil sont arrêtés et supprimés, **leurs
volumes sont conservés** : repasser en `lab` retrouve les données NetBox, Arkime ou n8n.
Relancer ensuite le portail (`systemctl restart ocellane-portal`) pour que ses liens suivent.

Pour l'IA, passer par `./install.sh --ia` : il configure aussi `OLLAMA_URL` côté portail et
télécharge le modèle.

## Ce que le profil change ailleurs

- **`.env`** : `OCELLANE_PROFILE` (lite, full ou lab) et `COMPOSE_PROFILES` (lu par
  `docker compose`). Les entrées `ia` et `proxy` déjà présentes sont conservées. Tous les
  secrets restent générés, même pour les services coupés : compose les exige pour lire le
  fichier, et un changement de profil ne demande ainsi aucune configuration.
- **Portail** : les URL des outils coupés (`OCELLANE_KIBANA_URL`, `_NTOPNG_`, `_ARKIME_`,
  `_NETBOX_`, et `OCELLANE_AUTOBLOCK_URL` dans `portal/.env`) sont vidées, ce qui retire
  leurs liens du menu et leurs contrôles de la page Statut. Elles reprennent leur valeur par
  défaut quand l'outil revient. La page Statut affiche le profil.
- **`make health`** : ne contrôle que les services du profil. Les autres sont listés
  « hors profil » sans compter comme une erreur ; la sortie `--json` les marque `disabled`
  et indique le profil.
- **`install.sh` / `scripts/upgrade.sh`** : l'initialisation d'Arkime et les data views
  Kibana ne sont faites que si ces services sont actifs.
- **Déploiement 2 VM** : `docker-compose.sensors.yml` et `docker-compose.data.yml` portent les
  mêmes profils ; poser `COMPOSE_PROFILES` à la main dans le `.env` de chaque VM.

## Mémoire : d'où viennent les chiffres

Mesure du 08/12/2026, `docker stats`, conteneurs démarrés depuis 5 minutes, **sans trafic
ni données** (index vides), heap Elasticsearch par défaut (2 Go) :

| Service | Mesuré |
|---|---|
| Elasticsearch | 2,5 Go |
| Kibana | 530 à 550 Mo |
| NetBox (web) | 0,9 à 1,1 Go |
| n8n | 100 à 330 Mo |
| ntopng | 170 à 190 Mo |
| Ollama (sans modèle chargé) | 190 Mo |
| PostgreSQL NetBox | 70 à 80 Mo |
| Grafana | 55 Mo |
| Filebeat | 45 à 50 Mo |
| Prometheus | 30 Mo |
| Blackbox, node-exporter, GoFlow2, Redis ×2 | < 15 Mo chacun |

Non mesurés (images construites par le projet ou indisponibles dans l'environnement de
mesure) et donc **estimés** : Zeek 512 Mo, Suricata 512 à 800 Mo (règles ET Open chargées),
Snort 512 Mo, beacon-detect et AutoBlock 128 Mo chacun, yara-scan 100 à 300 Mo (borné à 768 Mo), portail 150 Mo, CrowdSec 150 Mo,
worker NetBox 300 Mo, Arkime 0,5 à 1 Go, Ollama avec Mistral 4 à 5 Go.

Sous trafic réel, Elasticsearch et les moteurs grossissent avec le débit, et le système a
besoin de cache disque pour Elasticsearch : d'où des VM conseillées au double environ de la
mémoire mesurée à vide. Ces chiffres sont à confirmer sur le premier pilote
(`docker stats --no-stream` après une semaine de trafic). Sur une machine de 8 Go en `lab`,
réduire le heap : `ES_HEAP=-Xms1g -Xmx1g` dans `.env`.
