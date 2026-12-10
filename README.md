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

## Ce que vous obtenez

| Domaine | Ce que vous voyez |
|---|---|
| **Trafic** | Qui parle à qui, combien, avec quelle application. Flux de la sonde et NetFlow / IPFIX / sFlow de vos équipements. |
| **Performance** | Temps de réponse des applications, santé TCP (retransmissions, fenêtres pleines), suivi de SLA, sondes actives. |
| **Détection** | Jusqu'à trois moteurs sur le même trafic, beacons et mouvements latéraux, alertes regroupées en incidents. |
| **Preuves** | Journaux de connexion, DNS, HTTP et TLS ; capture des paquets en option. |
| **Exploitation** | Un portail, des tableaux de bord prêts, contrôle de santé, sauvegarde, mise à jour, rétention automatique. |
| **Assistants IA** | Un serveur MCP en lecture seule pour interroger la sonde depuis votre assistant. |

## Démarrer

1. **Une machine** Ubuntu 22.04 ou 24.04 : 4 vCPU et 8 Go de RAM suffisent pour le profil léger ([profils](docs/profils.md)).
2. **Une copie du trafic** : un port miroir (SPAN) ou un TAP vers une seconde carte réseau.
3. **L'installation** :
   ```bash
   git clone https://github.com/Ourslow/ocellane.git && cd ocellane
   ./install.sh
   ```
4. **Le portail** : ouvrez `http://<IP-de-la-sonde>:5050`. Les identifiants s'affichent à la fin de l'installation.

Plutôt une machine virtuelle à importer ? L'[image OVA](docs/vm.md) pose les mêmes questions dans le navigateur au premier démarrage.

Les premiers flux arrivent en quelques minutes. `make health` vérifie que tout tourne. Pas de trafic sous la main ? `make demo-data` remplit le portail avec des données de démonstration.

**Juste voir ?** Ouvrez la [démo en ligne](https://ourslow.github.io/ocellane/demo/) : une copie du portail, avec des données fictives, sans rien installer. Pour la démonstration complète sur votre poste : `make demo-up` ([détails](docs/demo-en-ligne.md)).

## Éditions

| | Community | Pro |
|---|---|---|
| | Ce dépôt. Gratuit, AGPL v3, sans limite. | Abonnement par sonde. |
| La sonde complète : flux, performance, détection, portail, tableaux de bord | ✓ | ✓ |
| IA locale, rapports, conformité, comptes et rôles, support | | ✓ |

L'édition Community ne sera jamais bridée. Détail : [docs/edition-pro.md](docs/edition-pro.md).

## Questions fréquentes

**Quelle machine faut-il ?**
Le profil léger tourne avec environ 4 Go de RAM utilisés (VM de 4 vCPU et 8 Go). Le profil complet demande 8 à 12 Go, le profil labo avec tous les services 16 Go. Le disque dépend du volume de trafic et de la rétention.

**La sonde peut-elle gêner mon réseau ?**
Non. Elle écoute une copie du trafic et n'est jamais en coupure. Elle ne bloque rien par défaut ; le blocage automatique est une option à activer.

**Combien de temps les données sont-elles gardées ?**
30 jours pour les journaux et les flux, 90 jours pour les détections, purgés automatiquement. Tout se règle dans `.env` (`ES_RETENTION_DAYS`…). La capture complète des paquets est une option, coupée dans le profil léger.

**Mes données sortent-elles du réseau ?**
Non. L'analyse et le stockage restent sur la sonde. Elle télécharge seulement ses images, ses règles de détection et des listes publiques de menaces.

**Y a-t-il de la télémétrie ?**
Aucune. La sonde n'appelle jamais l'éditeur, et la licence Pro se vérifie hors ligne.

**Et le trafic chiffré ?**
Il n'est pas déchiffré. La sonde exploite ce qui reste visible : noms de serveurs, certificats, durées, volumes et temps de réponse.

**Est-ce que ça remplace mon pare-feu ou mon antivirus ?**
Non, ça les complète. Ils protègent ; la sonde montre ce qui passe vraiment et ce qui leur a échappé.

**Quelle différence entre Community et Pro ?**
La Community est la sonde complète, sans limite de durée, de débit ni de nombre de sondes. La Pro ajoute ce qui sert à exploiter et à rendre compte : IA locale, rapports, conformité, comptes et rôles, support. Voir [Éditions](#éditions).

## Pour aller plus loin

Toute la partie technique est dans `docs/` :

| Je veux… | Lire |
|---|---|
| Comprendre comment c'est fait | [Architecture](docs/architecture.md) |
| Installer pas à pas, exploiter, dépanner | [Guide complet](docs/guide.md) |
| Choisir un déploiement (une VM, deux VM, léger ou complet) | [Déploiement](docs/deployment-guide.md) · [Profils](docs/profils.md) |
| Partir d'une machine virtuelle prête à l'emploi | [Machine virtuelle](docs/vm.md) |
| Savoir ce qui est détecté | [Alertes et détection](docs/alerts.md) |
| Brancher un assistant IA en lecture seule | [Serveur MCP](docs/mcp.md) |
| Suivre une démonstration | [Démo en ligne](https://ourslow.github.io/ocellane/demo/) · [Parcours de démo](docs/demo-parcours.md) · [Démonstration en lecture seule](docs/demo-en-ligne.md) |
| Savoir ce qui arrive | [Feuille de route](ROADMAP.md) |

Sous le capot : Zeek, Snort 3, Suricata 7, Elasticsearch, Grafana, Arkime, ntopng et NetBox, orchestrés par Docker Compose.

## Contribuer, signaler une faille

- Contribuer : [CONTRIBUTING.md](CONTRIBUTING.md).
- Faille de sécurité : pas d'issue publique, voir [SECURITY.md](SECURITY.md).

## Licence

Logiciel libre sous [GNU AGPL v3 ou ultérieure](LICENSE). Si vous modifiez Ocellane et l'offrez à d'autres à travers un réseau, vous leur donnez accès au code modifié.

Copyright (C) 2026 Nicolas Malok. Les briques tierces restent sous leurs licences respectives.
