# Registre des équipements (édition Pro)

La page *Équipements* montre ce que la sonde voit sur la période choisie, dans la limite de la
durée de conservation des journaux. L'édition Pro en garde la mémoire : un registre de tous les
équipements vus au moins une fois, une alerte quand un équipement inconnu apparaît, et un rapport
d'inventaire à remettre ou à archiver.

## Le registre

Page *Registre des équipements* (`/inventory/registry`). Chaque équipement y garde :

- son premier et son dernier vu, ses adresses et ses noms successifs ;
- les services qu'il a rendus, son score actuel et le plus haut atteint ;
- un statut (**connu**, **inconnu**, **ignoré**), un libellé libre, et qui a décidé, quand.

Un équipement est reconnu par son adresse MAC quand le DHCP l'annonce, sinon par son adresse IP. Un
poste qui change d'adresse reste donc le même équipement ; un équipement à adresse fixe qui n'émet
jamais de DHCP est suivi par son adresse.

La première analyse sert de **référence** : tout ce qui a été vu sur les 7 derniers jours est marqué
connu. Lancez-la quand le réseau est dans son état habituel (bouton **Analyser maintenant**), puis
relisez la liste. Les analyses suivantes ont lieu toutes les 15 minutes.

## Équipement inconnu

Un équipement jamais vu entre au registre avec le statut **inconnu**. Il est signalé :

- sur la page, en tête de liste, et dans le journal ;
- sur un webhook, un message par analyse : `INVENTORY_WEBHOOK_URL` dans `.env`, sinon le webhook
  des seuils (`THRESHOLD_WEBHOOK_URL`). Le message a la forme `{"text": "…"}`.

Il reste inconnu tant qu'un opérateur ne l'a pas qualifié : **connu** (avec un libellé, par exemple
« imprimante RDC »), ou **ignoré** pour un équipement de passage. Il n'est signalé qu'une fois.
Le rôle lecture consulte le registre sans pouvoir décider.

## Ticket pour un équipement inconnu

Chaque équipement inconnu peut donner lieu à un ticket, qui suit la même chaîne que les autres
tickets de la sonde : un brouillon dans `tickets/drafts/`, envoyé à ServiceNow ou à Jira par la
synchronisation ITSM (`docs/itsm-setup.md`).

- **À la demande** : lien « Créer un ticket » sur la ligne de l'équipement, tant qu'il est inconnu.
- **Automatiquement** : avec `INVENTORY_AUTO_TICKET=true`, un ticket est créé dès qu'une analyse
  signale un équipement inconnu, 10 au plus par analyse (les suivants restent signalés et gardent
  le lien « Créer un ticket »). La première analyse, qui sert de référence, n'en crée aucun.

Le ticket donne l'adresse, la MAC, le nom, les dates de premier et dernier vu, les services rendus
et le score, avec trois étapes : identifier l'équipement, le marquer connu ou ignoré dans le
registre, l'isoler s'il n'est pas légitime. Sa priorité est `INVENTORY_TICKET_PRIORITY` (`medium`
par défaut), sa catégorie `inventory`. Un équipement n'a jamais deux tickets : le registre garde
l'identifiant du sien, affiché sur sa ligne et dans le journal. Marquer l'équipement connu ne
ferme pas le ticket dans l'outil de tickets.

## Journal

Le registre note aussi, pour les équipements déjà connus : un nouveau service rendu, un changement
d'adresse ou de nom, un retour après une longue absence (30 jours par défaut), et chaque décision.

## Rapport d'inventaire

`/inventory/report` est une page imprimable : chiffres clés, équipements inconnus à qualifier,
changements des 30 derniers jours, registre complet. En PDF, depuis la page *Rapports PDF* (bouton
**Rapport d'inventaire**) ou planifié, par exemple le 1er de chaque mois à 7 h :

```cron
0 7 1 * *  cd /opt/ocellane && python3 /opt/ocellane-pro/scripts/generate-report-pdf.py --kind inventory
```

Le PDF rejoint l'historique de la page *Rapports PDF*. Sans `--kind`, la même commande produit le
rapport exécutif. La conversion demande `wkhtmltopdf` sur la sonde.

## Réglages

| Variable (`.env`) | Défaut | Rôle |
|---|---|---|
| `INVENTORY_SCAN_SECONDS` | `900` | intervalle entre deux analyses |
| `INVENTORY_ABSENT_DAYS` | `30` | délai après lequel un équipement est compté absent |
| `INVENTORY_WEBHOOK_URL` | vide | webhook des équipements inconnus (repli : `THRESHOLD_WEBHOOK_URL`) |
| `INVENTORY_AUTO_TICKET` | `false` | crée un ticket pour chaque équipement inconnu |
| `INVENTORY_TICKET_PRIORITY` | `medium` | priorité de ces tickets : `critical`, `high`, `medium` ou `low` |

Par API : `POST /api/inventory/scan` lance une analyse, `GET /api/inventory/registry?status=unknown`
renvoie le registre.

## Limites

- L'inventaire est passif : un équipement qui ne communique pas, ou dont le trafic ne passe pas
  par le point de copie, n'apparaît pas.
- Sans DHCP observé, deux équipements qui se succèdent sur la même adresse sont vus comme un seul.
- Les adresses MAC aléatoires des téléphones font apparaître un équipement inconnu à chaque
  nouveau réseau ou renouvellement : le statut **ignoré** sert à cela.
- Le registre et son journal sont dans `portal/data/` (`inventory-registry.json`,
  `inventory-events.jsonl`) et font partie de la sauvegarde.
