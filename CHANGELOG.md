# Changelog

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/). Versions : [SemVer](https://semver.org/lang/fr/).

## Non publié

### Ajouté
- **Chaînes d'attaque par hôte (édition Pro).** Toutes les alertes d'un hôte interne sur plusieurs jours, rangées en cinq étapes (reconnaissance, accès, contrôle, mouvement latéral, exfiltration) avec un score, pour voir d'un coup d'œil qu'un poste a été scanné, compromis puis contrôlé de l'extérieur ; les hôtes qui partagent un même attaquant forment une campagne. Voir [docs/chaines-attaque.md](docs/chaines-attaque.md). Côté Community, la page *Incidents* affiche un lien vers la chaîne de l'hôte quand une extension le fournit.
- **Rattachement MITRE ATT&CK de toutes les alertes.** Chaque alerte porte sa tactique et sa technique ATT&CK, quelle que soit sa source : règles Snort et Suricata (maison ou tierces), notices Zeek, beacon-detect, règles d'alerte Grafana. Nouvelle page *Couverture ATT&CK* : la matrice des 14 tactiques, les techniques que la sonde sait détecter et celles vues sur la période. Le rattachement déduit d'une règle tierce sans métadonnées est marqué « ≈ ». Aussi dans l'export CSV, l'API (`/api/attack/coverage`), les labels Grafana et l'outil MCP `attack_coverage`. Voir [docs/mitre-attack.md](docs/mitre-attack.md).
- **Rapport de conformité mensuel automatique (édition Pro).** Le rapport du mois précédent peut être produit le 1er de chaque mois et annoncé sur un webhook ; chaque rapport signale ce qui a progressé ou reculé depuis le mois d'avant. Voir [docs/rapport-conformite.md](docs/rapport-conformite.md).
- **Rapport de conformité mensuel (édition Pro).** Chaque mois, un rapport PDF montre, mesure par mesure de NIS2 (art. 21.2) et contrôle par contrôle de l'ISO/IEC 27001:2022, ce que la sonde a réellement mesuré, avec un statut et ses limites ; les chiffres d'un mois terminé sont figés et signés par la sonde. Voir [docs/rapport-conformite.md](docs/rapport-conformite.md). Rien ne change en Community.
- **Actions MCP (édition Pro).** Un assistant IA peut demander un dossier de preuves, un brouillon de ticket, une décision sur un équipement ou un rapport, et, si l'administrateur l'autorise, le blocage d'une adresse publique ou un automatisme de sa liste ; rien ne s'exécute sans la validation d'une personne dans le portail. Le point d'accès `/mcp` de la Community reste en lecture seule, et le serveur MCP accepte un second point d'accès déclaré par une extension. Voir [docs/mcp-actions.md](docs/mcp-actions.md).
- **Lot de sondes préconfigurées (édition Pro).** La console du parc prépare un fichier de réponses par sonde : la machine virtuelle qui le trouve à son premier démarrage s'installe sans assistant et se rattache à la console. Voir [docs/lot-de-sondes.md](docs/lot-de-sondes.md).
- **Ticket pour un équipement inconnu (édition Pro).** Le registre des équipements peut ouvrir un ticket pour chaque équipement inconnu, à la demande ou automatiquement. Voir [docs/registre-equipements.md](docs/registre-equipements.md).
- **Parc de sondes (édition Pro).** L'édition Pro peut réunir l'état de plusieurs sondes sur une console : chaque sonde lui envoie un résumé de compteurs en HTTPS sortant, sans adresse ni nom de machine. Voir [docs/console-multi-sondes.md](docs/console-multi-sondes.md).
- **Machine virtuelle prête à l'emploi.** `make ova` construit une image OVA à importer dans VMware, Proxmox ou VirtualBox. Au premier démarrage, un assistant dans le navigateur demande l'interface de capture, le profil, le mot de passe et l'adresse publique, installe la sonde et affiche son contrôle de santé. L'image ne contient aucun secret : tout est créé sur la machine qui démarre. Voir [docs/vm.md](docs/vm.md).
- **Registre des équipements (édition Pro).** L'édition Pro garde la mémoire de chaque équipement vu, signale tout équipement inconnu (page et webhook) et produit un rapport d'inventaire. Voir [docs/registre-equipements.md](docs/registre-equipements.md). Côté Community, une extension peut maintenant déclarer une tâche périodique.
- **Dossier de preuves (édition Pro).** L'édition Pro exporte les preuves d'une alerte ou d'un incident en une archive signée par la sonde (résumé PDF, journaux bruts, PCAP, empreintes SHA-256), à transmettre ou à joindre à un ticket ServiceNow ou Jira. Voir [docs/dossier-preuves.md](docs/dossier-preuves.md). Rien ne change en Community.
- **Preuves d'une alerte.** Chaque alerte de la page *Alertes IDS*, Snort compris, ouvre ses preuves : flux Zeek et journaux de la même connexion (DNS, HTTP, TLS, fichiers, notices), alertes des autres moteurs, activité de la paire d'hôtes sur ± 5 min, sessions et PCAP capturés si l'option `arkime` est active. Aussi depuis la page *Incidents*, qui propose en plus les sessions et le PCAP de tout l'incident. Aussi par API : `/api/evidence`. Voir [Vérifier une alerte](docs/alerts.md#vérifier-une-alerte).
- **Démonstration en lecture seule.** `make demo-up` lance sur votre poste le portail avec des données fictives, sans compte et sans rien capturer : mode `OCELLANE_DEMO=true`, lecture seule, bandeau « données fictives ». Voir [docs/demo-en-ligne.md](docs/demo-en-ligne.md). Les alertes simulées ont maintenant leur flux et leurs journaux, pour que leurs preuves soient remplies.
- **Démo en ligne.** Une copie figée de la démonstration est publiée avec le site : [ourslow.github.io/ocellane/demo](https://ourslow.github.io/ocellane/demo/). Toutes les pages, des données fictives, rien à installer ; elle est refaite chaque nuit. `scripts/demo/snapshot.js` produit la même copie pour un autre hébergement. Voir [docs/demo-en-ligne.md](docs/demo-en-ligne.md#la-copie-figée-en-ligne).
- **Inventaire des équipements.** Nouvelle page *Équipements* : chaque adresse interne vue dans le trafic, sans agent ni scan, avec premier et dernier vu, volume, services rendus, nom et MAC annoncés en DHCP, logiciels identifiés, et un score par hôte sur 100 qui explique ses raisons (alertes, beacons, services à risque exposés, logiciels obsolètes). Export CSV.

### Corrigé
- La page *Analyse PCAP* ne se chargeait pas quand l'assistant IA n'était pas activé.
- Santé TCP : le pourcentage de retransmissions et de zero-windows d'un hôte pouvait s'afficher à 100 % à tort. Il se rapporte maintenant à toutes les connexions de l'hôte.
- Un service qui n'est pas déployé (Grafana ou Prometheus sans adresse, comme dans la démonstration) n'est plus signalé « indisponible » sur l'accueil et la page *Statut*, et ses liens disparaissent.
- Données de démonstration plus plausibles : alertes critiques rares, temps de réponse DNS réalistes, deux jours d'événements pour que la comparaison avec la période précédente ait un sens.

## 2.2.0 — première publication publique

Première version publique de Ocellane Community, issue d'un développement privé.

- Trois moteurs de détection sur le même trafic : Zeek 6.2, Snort 3, Suricata 7 ; NetFlow / IPFIX / sFlow (GoFlow2), sondes actives (Blackbox).
- Portail unifié : flux, temps de réponse applicatif, santé TCP, SLA, seuils, hostgroups, pivot IP, topologie, alertes, incidents, audit, analyse PCAP.
- Elasticsearch, Grafana (dashboards fournis), Kibana, Arkime, ntopng, NetBox, CrowdSec, n8n.
- Installation en une commande, accès HTTPS unique (Caddy) avec authentification unifiée, Content-Security-Policy, santé (`make health`), sauvegarde, restauration, mise à jour, rétention ILM.
- Déploiement sur une VM ou sur deux (capteurs / données) ; images des moteurs publiées sur GHCR.
- Point d'extension pour l'édition Pro (`docs/edition-pro.md`).
