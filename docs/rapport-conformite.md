# Rapport de conformité mensuel NIS2 / ISO 27001 (édition Pro)

La page *Conformité* montre ce que la sonde peut couvrir, en théorie, pour chaque référentiel.
Le rapport mensuel montre ce qu'elle a **réellement mesuré** sur un mois civil : pour chaque mesure
de la directive NIS2 (article 21.2) et chaque contrôle de l'ISO/IEC 27001:2022 (Annexe A) qu'elle
outille, des indicateurs chiffrés, un statut et leurs limites.

Le rapport rassemble des éléments de preuve techniques. Il ne vaut pas certification et ne couvre
pas les mesures organisationnelles, humaines ou physiques, qu'il liste comme « hors périmètre ».

Clé de licence : `compliance` (la même que la page *Conformité* ; `reports` n'est pas nécessaire).

## Obtenir le rapport

- **À l'écran** : page *Conformité*, carte *Rapport de conformité mensuel*, choisir le mois puis
  **Voir le rapport** (page imprimable `/compliance/report?period=AAAA-MM`).
- **En PDF** : même carte, **Générer le PDF**. Le fichier rejoint l'historique de la page
  *Rapports PDF*. En ligne de commande ou depuis n8n :

  ```bash
  python3 pro/scripts/generate-report-pdf.py --kind compliance --period 2026-11
  ```

  Sans `--period`, le portail prend le mois précédent. Par API :
  `POST /api/reports/generate` avec `{"kind": "compliance", "period": "2026-11"}`.
- **En données** : `GET /api/compliance/report?period=2026-11` renvoie les chiffres, leur empreinte
  SHA-256, la signature et la clé publique de la sonde.

## Génération automatique

Dans `.env` :

```bash
COMPLIANCE_MONTHLY=true          # désactivé par défaut
COMPLIANCE_MONTHLY_HOUR=6        # heure UTC, le 1er du mois
COMPLIANCE_WEBHOOK_URL=          # facultatif : message à la fin de la génération
```

Le 1er de chaque mois, à partir de l'heure prévue, le portail fige le mois précédent, en fait un PDF
dans `reports/` (historique de la page *Rapports PDF*) et poste sur le webhook un message
`{"text": …, "period": …, "summary": …, "sha256": …}` (même champ `text` que les autres alertes du
portail). Si le portail était arrêté le 1er, la génération se fait au démarrage suivant. Elle n'a
lieu qu'une fois par mois, même avec plusieurs processus du portail. Sans `wkhtmltopdf` sur la
sonde, les chiffres sont quand même figés et l'historique indique l'échec du PDF, à refaire depuis
la page *Conformité*.

## Comparaison avec le mois précédent

Quand le mois précédent est figé sur la sonde, le rapport rappelle ses totaux dans la synthèse et
signale, exigence par exigence, ce qui a progressé ou reculé. Le mois précédent n'est jamais
recalculé pour la comparaison.

Le mois en cours est **provisoire** (bandeau sur le rapport) : ses chiffres bougent jusqu'à la fin
du mois.

## Indicateurs

| Indicateur | Mesuré sur le mois | NIS2 art. 21.2 | ISO 27001 |
|---|---|---|---|
| Continuité de la journalisation | part des heures avec des journaux, par source (Zeek, Snort, Suricata, flux) | (b), (f) | A.8.15, A.8.16 |
| Conservation des journaux | date du plus ancien journal Zeek présent | (b) | A.8.15 |
| Détections des moteurs | alertes Snort et Suricata, critiques, principales règles, tactiques ATT&CK | (b), (f) | A.5.25, A.8.16 |
| Traitement des alertes critiques | tickets et dossiers de preuves créés dans la sonde | (b) | A.5.25, A.5.26 |
| Dossiers de preuves | dossiers exportés et signés | (b) | A.5.28 |
| Renseignement sur les menaces | correspondances avec les listes d'indicateurs (Zeek Intel) | (b), (d) | A.5.7 |
| Inventaire des équipements | équipements au registre, nouveaux, inconnus non qualifiés | (a), (i) | A.5.9 |
| Exposition des services | connexions vers des services à risque, balayages de ports | (a), (e), (i) | A.8.20, A.8.21 |
| Cryptographie des flux | sessions TLS < 1.2, suites faibles, certificats invalides | (h) | A.8.24 |
| Authentification en clair | formulaires HTTP envoyés sans chiffrement | (h), (j) | A.5.17, A.8.24 |
| Logiciels obsolètes | versions anciennes repérées passivement | (e) | A.8.8 |
| Communications suspectes | beaconing, DNS à forte entropie | (b), (d) | A.8.16 |

Statuts : **conforme**, **à surveiller**, **écart**, **non mesuré** (source absente ou
Elasticsearch injoignable). Le statut d'une exigence est le plus mauvais de ses indicateurs ; une
exigence dont un indicateur n'a pas pu être mesuré n'est jamais déclarée conforme. Les mesures
NIS2 (c) et (g) et les contrôles ISO A.5.1 à A.5.6, A.6, A.7 et A.8.13 sont « hors périmètre ».

## Seuils

Valeurs par défaut, remplaçables une par une dans `portal/data/compliance-thresholds.json` :

```json
{
  "logging_ok_pct": 99,
  "logging_watch_pct": 95,
  "tls_obsolete_gap_pct": 1,
  "cleartext_gap": 1,
  "risky_services_gap": 200,
  "software_gap": 5,
  "unknown_watch_days": 7
}
```

Les seuils appliqués sont imprimés en annexe de chaque rapport.

## Mois figés et signés

À sa première consultation après la fin du mois, le rapport est figé dans
`portal/data/compliance/AAAA-MM.json` et signé (Ed25519) avec la clé de la sonde, celle des
dossiers de preuves (`portal/data/evidence-signing.pem`, voir [dossier de preuves](dossier-preuves.md)).
Un mois figé ne se recalcule plus : il reste identique même quand la rétention a purgé les index, ou
si les seuils changent ensuite. Le rapport signale une signature qui ne correspond plus.

Vérifier un mois figé hors de la sonde, avec la clé publique renvoyée par l'API :

```bash
base64 -d 2026-11.json.sig > 2026-11.sig
openssl pkeyutl -verify -pubin -inkey cle-publique.pem -rawin -in 2026-11.json -sigfile 2026-11.sig
```

Pour recalculer un mois (après une correction des données, par exemple), supprimer ses deux
fichiers : le rapport suivant le refait et le signe à nouveau.

## Limites

Chaque indicateur imprime sa limite dans le rapport. En résumé : la sonde ne voit que le segment
observé et les flux qui passent par son point d'écoute ; elle compte les traitements tracés chez
elle (tickets, dossiers de preuves), pas ceux faits dans un autre outil ; la présence de journaux
heure par heure ne prouve pas l'absence de pertes de paquets.
