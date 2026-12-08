<div align="center">

<img src="brand/logo.svg" alt="Ocellane" width="300">

### Voyez ce qui se passe sur votre réseau.

Ce qui ralentit. Ce qui menace. Sur un seul écran, chez vous.

[![Licence : AGPL v3](https://img.shields.io/badge/Licence-AGPL_v3-3b5bdb.svg)](LICENSE)
[![CI](https://github.com/Ourslow/ocellane/actions/workflows/ci.yml/badge.svg)](https://github.com/Ourslow/ocellane/actions/workflows/ci.yml)

<img src="site/assets/img/home.webp" alt="Portail Ocellane : état du réseau, trafic, alertes, temps de réponse" width="860">

</div>

## En bref

Ocellane est une sonde réseau open-source. Elle écoute une copie de votre trafic et vous montre, dans un portail :

- **Ce qui ralentit** : qui consomme, quelle application répond mal, réseau ou serveur.
- **Ce qui menace** : trois moteurs de détection sur le même trafic, des alertes triées.
- **Ce qui s'est passé** : les flux, les journaux et les paquets, pour vérifier.

Tout tourne sur votre machine. Aucune donnée ne sort.

**Pour qui ?** Les PME et les infogérants qui n'ont pas de SOC.

## Démarrer

Il faut une machine Ubuntu (22.04 ou 24.04, 4 vCPU, 16 Go de RAM) et un port miroir.

```bash
git clone https://github.com/Ourslow/ocellane.git && cd ocellane
./install.sh
```

Trente minutes plus tard, le portail affiche vos premiers flux. Pas de trafic sous la main ? `make demo-data` remplit le portail avec des données de démonstration.

## Éditions

| | Community | Pro |
|---|---|---|
| | Ce dépôt. Gratuit, AGPL v3, sans limite. | Abonnement par sonde. |
| La sonde complète : flux, performance, détection, portail, tableaux de bord | ✓ | ✓ |
| IA locale, rapports, conformité, comptes et rôles, support | | ✓ |

L'édition Community ne sera jamais bridée. Détail : [docs/edition-pro.md](docs/edition-pro.md).

## Pour aller plus loin

Toute la partie technique est dans `docs/` :

| Je veux… | Lire |
|---|---|
| Comprendre comment c'est fait | [Architecture](docs/architecture.md) |
| Installer pas à pas, exploiter, dépanner | [Guide complet](docs/guide.md) |
| Choisir un déploiement (une VM, deux VM, léger ou complet) | [Déploiement](docs/deployment-guide.md) · [Profils](docs/profils.md) |
| Savoir ce qui est détecté | [Alertes et détection](docs/alerts.md) |
| Brancher un assistant IA en lecture seule | [Serveur MCP](docs/mcp.md) |
| Suivre une démonstration | [Parcours de démo](docs/demo-parcours.md) |

Sous le capot : Zeek, Snort 3, Suricata 7, Elasticsearch, Grafana, Arkime, ntopng et NetBox, orchestrés par Docker Compose.

## Contribuer, signaler une faille

- Contribuer : [CONTRIBUTING.md](CONTRIBUTING.md).
- Faille de sécurité : pas d'issue publique, voir [SECURITY.md](SECURITY.md).

## Licence

Logiciel libre sous [GNU AGPL v3 ou ultérieure](LICENSE). Si vous modifiez Ocellane et l'offrez à d'autres à travers un réseau, vous leur donnez accès au code modifié.

Copyright (C) 2026 Nicolas Malok. Les briques tierces restent sous leurs licences respectives.
