# Chaînes d'attaque par hôte (édition Pro)

La page *Incidents* regroupe les alertes par fenêtre de 5 minutes, toutes machines confondues : une
attaque qui s'étale sur deux jours y apparaît en dizaines d'incidents sans lien entre eux. L'édition
Pro suit chaque hôte interne dans la durée : toutes les alertes qui le touchent sont rangées en cinq
étapes, de la reconnaissance à l'exfiltration, pour voir d'un coup d'œil qu'un poste a été scanné,
puis compromis, puis contrôlé de l'extérieur.

## La liste

Page *Chaînes d'attaque* (`/chains`, menu Sécurité). Une ligne par hôte, triée par score :

- l'hôte, et s'il appartient à un groupe d'hôtes critique ;
- la progression : cinq pastilles, en couleur pour les étapes atteintes, en rouge pour la plus avancée ;
- la dernière activité, les moteurs qui ont vu quelque chose, la campagne éventuelle.

Filtres : période (24 h, 72 h par défaut, 7 jours), étape minimale, groupe d'hôtes.

Une chaîne n'apparaît que si l'hôte **franchit deux étapes**, ou une seule à partir du **contrôle**
(une balise vers l'extérieur suffit). Un scan isolé reste sur les pages *Alertes IDS* et *Incidents* :
c'est ce qui retire le bruit.

## Les cinq étapes

Chaque alerte est rangée à partir de sa tactique MITRE ATT&CK (rattachement fait par le portail
pour Suricata, Snort, les notices Zeek et les balises) :

| Étape | Tactiques ATT&CK | Exemple |
| --- | --- | --- |
| Reconnaissance | Reconnaissance, Discovery | scan de ports |
| Accès | Initial Access, Execution, Credential Access, Persistence, Privilege Escalation, Defense Evasion, Resource Development | exploit web, force brute |
| Contrôle | Command and Control | balise régulière vers une adresse externe, tunnel DNS |
| Mouvement latéral | Lateral Movement | SMB ou RDP vers un autre poste interne |
| Exfiltration | Collection, Exfiltration, Impact | gros envoi sortant |

Une alerte sans tactique reste dans la chaîne (ligne « Non classées » de la frise) sans faire avancer
l'étape.

**Quel hôte ?** Seules les adresses internes ont une chaîne : réseaux privés (10/8, 172.16/12,
192.168/16, 100.64/10, fc00::/7) ou la liste `CHAINS_INTERNAL_NETS`. Une alerte entre un hôte interne
et une adresse externe va dans la chaîne de l'hôte interne, qu'il soit source ou cible. Une alerte
entre deux hôtes internes compte pour les deux : c'est elle qui relie le premier poste compromis au
suivant.

## Le score

De 0 à 100, pour trier la liste :

| Critère | Points |
| --- | --- |
| Étape la plus avancée (reconnaissance → exfiltration) | 8, 20, 28, 34, 40 |
| Chaque étape distincte au-delà de la première | + 4 |
| Étapes atteintes dans l'ordre (reconnaissance avant accès, avant contrôle…) | + 10 |
| Gravité la plus haute (1, 2, 3) | + 15, + 8, + 3 |
| Plusieurs moteurs (deux IDS, ou trois sources) | + 7 |
| Hôte d'un groupe critique (`CHAINS_CRITICAL_GROUPS`) | + 12 |

Au-dessus de 70, la chaîne est en rouge ; de 40 à 69, en orange.

## Les campagnes

Quand plusieurs chaînes partagent une adresse externe (même attaquant, même serveur de contrôle), elles
portent le même badge de campagne (`C-xxxxxx`). La fiche d'un hôte liste les autres hôtes de la
campagne et l'adresse commune.

## La fiche d'un hôte

Page `/chains/<adresse>` :

- score, étape atteinte, nombre d'alertes, moteurs ;
- la frise : une ligne par étape, un point par alerte à son heure, pour voir l'ordre réel de l'attaque ;
- les adresses externes et les hôtes internes reliés, avec un lien vers leur propre chaîne ;
- les alertes, étape par étape, avec la technique ATT&CK (lien vers sa fiche) et le bouton *Preuves*
  de chaque alerte.

La fiche s'ouvre aussi pour un hôte sous le seuil d'affichage, pour contexte. La page *Incidents*
affiche un lien « Voir la chaîne de l'hôte » pour les hôtes internes de chaque incident.

## Dossier de preuves de la chaîne

Bouton **Exporter le dossier de la chaîne** (opérateur ou administrateur, clé de licence `evidence`
en plus de `chains`). Le portail recalcule la chaîne et construit le [dossier de preuves](dossier-preuves.md)
habituel avec :

- le résumé de la chaîne en tête du PDF (étapes, dates, techniques, adresses externes, campagne) ;
- la première alerte de chaque étape atteinte, puis les plus graves (10 au plus) ;
- les journaux bruts et la capture entre l'hôte et ses pairs sur les 6 dernières heures de la chaîne.

Case **Créer un ticket** : le ticket porte le dossier en pièce jointe, priorité critique au-dessus
de 70 ou pour une alerte de gravité 1, haute au-dessus de 40, moyenne sinon.

## Surveillance

Le portail analyse les chaînes en tâche de fond toutes les 15 minutes (`CHAINS_SCAN_SECONDS`), sur
72 h. Chaque hôte qui **atteint une nouvelle étape à partir du contrôle** (contrôle, mouvement latéral,
exfiltration) est :

- journalisé dans `portal/data/chains/events.jsonl` et affiché dans la carte *Progressions annoncées*
  de la page `/chains` ;
- annoncé sur `CHAINS_WEBHOOK_URL` (défaut : `THRESHOLD_WEBHOOK_URL`), un message par analyse au
  format `{"text": …}` des seuils ;
- avec `CHAINS_AUTO_TICKET=true`, l'objet d'un brouillon de ticket dans `tickets/drafts/`
  (catégorie `attack_chain`, priorité selon le score), un par hôte et par étape, 10 au plus par
  analyse ; `itsm-sync.py` l'envoie ensuite à l'ITSM.

Une étape déjà annoncée ne l'est plus. La reconnaissance et l'accès seuls ne sont jamais annoncés
(trop fréquents) : ils restent visibles sur la page. La **première analyse sert de référence** : les
chaînes déjà présentes sont notées sans être annoncées. Un hôte calme depuis 14 jours repart de zéro.
Bouton **Analyser maintenant** sur la page (ou `POST /api/chains/scan`).

## Rapport exécutif

Le rapport exécutif (page *Rapport*, PDF) a une section « Chaînes d'attaque (72 h) » : les dix
chaînes les plus graves et les progressions annoncées sur 7 jours.

## Assistant IA (MCP)

Outil de lecture `attack_chains(hours, host)` sur le point d'accès de l'extension (`/mcp/actions`,
voir [mcp-actions.md](mcp-actions.md)) : sans `host`, les chaînes de la période ; avec `host`, la
chaîne de l'hôte et ses 20 alertes les plus récentes. Les adresses internes sont pseudonymisées si
`MCP_REDACT=internal`.

## API

| Appel | Réponse |
| --- | --- |
| `GET /api/chains?hours=72` | chaînes affichées, forme courte (sans les alertes) |
| `GET /api/chains/<adresse>?hours=72` | une chaîne et ses 100 alertes les plus récentes |
| `POST /api/chains/<adresse>/pack` (`{"hours": 72, "ticket": false}`) | dossier de preuves de la chaîne |
| `POST /api/chains/scan` | analyse immédiate (référence la première fois) |
| `GET /api/chains/events` | 200 dernières progressions annoncées |

## Réglages

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `CHAINS_INTERNAL_NETS` | réseaux privés | réseaux internes, CIDR séparés par des virgules |
| `CHAINS_CRITICAL_GROUPS` | vide | groupes d'hôtes critiques (noms de la page *Groupes d'hôtes*) |
| `CHAINS_SCAN_SECONDS` | 900 | intervalle de l'analyse de fond (60 au moins) |
| `CHAINS_WEBHOOK_URL` | `THRESHOLD_WEBHOOK_URL` | webhook des progressions |
| `CHAINS_AUTO_TICKET` | `false` | brouillon de ticket à chaque étape franchie |

## Limites

- Le calcul lit au plus 5 000 alertes IDS et 2 000 notices Zeek et balises par période ; au-delà, la
  page le signale et ne garde que les plus récentes. Réduire la période donne une vue complète.
- Le résultat est gardé 60 s : une alerte toute fraîche peut mettre une minute à apparaître.
- Une adresse interne partagée (NAT, serveur mandataire) mélange les alertes de plusieurs postes.
- Le rangement par étape dépend du rattachement ATT&CK des règles : une règle sans tactique compte
  dans la chaîne mais ne la fait pas avancer.
