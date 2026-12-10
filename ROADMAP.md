# Feuille de route

Ce qui est prévu pour les prochaines versions, et dans quelle édition. Les dates ne sont pas fixées : l'ordre ci-dessous est l'ordre de priorité.

**Principe.** L'édition Community reste une sonde complète et utile : installation, moteurs, portail, tableaux de bord, santé et documentation ne seront jamais payants. L'édition Pro ajoute ce qui sert à exploiter plusieurs sondes, à produire des livrables et à être accompagné (voir [docs/edition-pro.md](docs/edition-pro.md)).

Pour proposer une idée ou réagir à une ligne : ouvrez une issue « Proposer une fonction ».

## Prochaines étapes

### 1. Une machine virtuelle prête à l'emploi

Aujourd'hui, il faut une machine Ubuntu, `git` et une trentaine de minutes. Demain : importer une image, répondre à quelques questions, voir ses premiers flux.

| Community | Pro |
|---|---|
| Image OVA pour Proxmox et VMware, puis image ISO d'installation. | Préconfiguration d'un lot de sondes (fichier de réponses) pour les déploiements chez plusieurs clients. |
| Assistant de premier démarrage dans le navigateur : interface de capture, profil (`lite`, `full`, `lab`), mot de passe, adresse publique. | |
| Contrôle `make health` affiché à la fin de l'assistant. | |

État : image OVA et assistant de premier démarrage faits (voir [Machine virtuelle](docs/vm.md)). Restent l'image publiée avec chaque version et l'image ISO d'installation.

### 2. De l'alerte à la preuve, directement

Chaque alerte et chaque incident ouvrent tout ce qui permet de la vérifier, sans recopier d'adresse ni de date.

État : fait. En Community, sur les pages Alertes IDS et Incidents (voir [Vérifier une alerte](docs/alerts.md#vérifier-une-alerte)). En Pro, le dossier de preuves exporté et joint au ticket (voir [Dossier de preuves](docs/dossier-preuves.md)).

| Community | Pro |
|---|---|
| Sur la fiche d'une alerte : les connexions et journaux Zeek liés (Community ID), les autres moteurs qui ont vu la même session, les flux de la même paire d'hôtes. | Dossier de preuves exporté en un fichier (résumé PDF, journaux, PCAP et empreintes signées par la sonde) et joint au ticket ITSM. |
| Les paquets capturés sur une fenêtre de ± 5 minutes autour de l'alerte, téléchargeables en PCAP. | |

### 3. Voir avant d'installer

État : la démonstration en lecture seule se lance en une commande (`make demo-up`, [docs/demo-en-ligne.md](docs/demo-en-ligne.md)), une copie figée de cette démonstration est [en ligne](https://ourslow.github.io/ocellane/demo/), et le script de la vidéo est écrit ([docs/video-2-minutes.md](docs/video-2-minutes.md)). Reste le tournage.

| Community | Pro |
|---|---|
| Une démo publique en ligne, en lecture seule, alimentée uniquement par des données de démonstration (`make demo-data`). | — |
| Une vidéo de deux minutes en tête du README et du site : brancher, voir, comprendre une alerte. | |

### 4. Inventaire des équipements et score par hôte

Répondre d'abord à « qu'y a-t-il sur mon réseau, et qu'est-ce qui pose problème ? », sans agent ni configuration.

État : fait en Community (page *Équipements*, export CSV). En Pro : registre durable, alerte sur un équipement inconnu et rapport d'inventaire (voir [Registre des équipements](docs/registre-equipements.md)). La vue de plusieurs sondes commence avec le [parc de sondes](docs/console-multi-sondes.md) (édition Pro) : appairage et page d'ensemble faits, regroupement par client et historique à venir. Reste la synchronisation avec NetBox.

| Community | Pro |
|---|---|
| Liste des équipements découverts passivement (DHCP, logiciels et services observés, premier et dernier vu), synchronisable avec NetBox. | Vue consolidée de toutes les sondes d'un parc ou d'un client. |
| Score par hôte qui résume ses alertes, sa santé réseau et son exposition. | Historique long, rapport d'inventaire planifié et alerte sur un équipement inconnu. |

### 5. Une communauté ouverte

| Community | Pro |
|---|---|
| Espace Discussions pour les questions et les retours de terrain. | Support avec engagement de délai (déjà inclus dans l'abonnement). |
| Cette feuille de route tenue à jour, notes de version lisibles, guide de contribution et modèles d'issue. | |
