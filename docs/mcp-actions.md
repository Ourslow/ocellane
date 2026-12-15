# Actions MCP (édition Pro)

Le [serveur MCP](mcp.md) de la Community est en lecture seule. L'édition Pro permet à un assistant IA
de **demander** une action. Il ne l'exécute jamais : une personne la valide dans le portail, et c'est
le portail qui agit. Fonction couverte par la clé de licence `mcp_actions`.

## Principe

1. Le modèle appelle un outil `request_…` avec la cible et un motif.
2. Le serveur contrôle la demande, la fige et répond « en attente de validation ».
3. La demande apparaît sur la page *Actions demandées* du portail.
4. Une personne habilitée la lit, avec ce que la sonde sait de la cible, puis la valide ou la refuse.
5. Le portail exécute exactement ce qui a été demandé, par le même code que le bouton de l'interface.
6. Le modèle lit le résultat avec `action_status`.

Le serveur MCP n'a aucun chemin d'exécution : il ne sait qu'écrire une demande. La validation exige
une session du portail, qu'aucun jeton MCP ne donne.

## Pourquoi une validation à chaque fois

Le modèle lit des données que l'attaquant écrit : noms de domaine, adresses web, champs d'en-tête. Un
texte piégé dans le trafic peut tenter de lui faire demander une action. La personne qui valide est
la parade. L'écran est donc construit pour elle :

- ce que la sonde sait de la cible (alertes, flux, journaux) est **calculé par le portail** au moment
  de l'affichage, jamais fourni par le modèle ;
- le motif du modèle est affiché comme « texte du modèle, non vérifié », sans lien cliquable, 500
  caractères au plus ;
- les paramètres ne changent plus après la demande ;
- une demande expire au bout de 30 minutes ; chaque demande se décide une par une.

## Activer

Tout est fermé par défaut. Quatre verrous doivent être ouverts, dans le `.env` de la sonde :

| Verrou | Réglage | Défaut |
|---|---|---|
| Activation | `MCP_ACTIONS=on` | `off` |
| Licence | clé `mcp_actions` ([Licence](licence.md)) | absente |
| Jeton | `MCP_ACTIONS_TOKEN`, 32 caractères au moins, différent de `MCP_TOKEN` | vide |
| Liste d'actions | `MCP_ACTIONS_ALLOW=evidence,ticket,device,report` (les autres : voir « Niveau 2 » plus bas) | vide |

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"    # valeur de MCP_ACTIONS_TOKEN
sudo systemctl restart ocellane-mcp ocellane-portal
```

La page *Actions demandées* montre l'état de chaque verrou. Si l'un d'eux se referme, les demandes en
attente ne peuvent plus qu'être refusées.

## Brancher un client

Les demandes passent par un point d'accès à part : `https://<sonde>/mcp/actions`, avec
`Authorization: Bearer <MCP_ACTIONS_TOKEN>`. Il sert les outils de lecture et les outils de demande.
Le point d'accès `/mcp` ne change pas : avec le jeton de lecture, un client ne voit aucun outil
`request_…`, et le jeton de lecture est refusé sur `/mcp/actions`.

En local, sans jeton : `python3 mcp_server.py --stdio --actions` (les trois autres verrous
s'appliquent).

## Outils

| Outil | Ce qu'il demande | Qui valide |
|---|---|---|
| `request_evidence_pack` | le [dossier de preuves](dossier-preuves.md) d'une alerte | opérateur ou administrateur |
| `request_ticket` | un brouillon de ticket pour une alerte, avec son dossier de preuves en pièce jointe ; priorité `critical`, `high`, `medium` ou `low` | opérateur ou administrateur |
| `request_device_decision` | de marquer connu ou d'ignorer un équipement du [registre](registre-equipements.md), désigné par son adresse MAC ou IP | opérateur ou administrateur |
| `request_report` | un rapport PDF : `executive`, `inventory` ou `compliance` (avec sa période `AAAA-MM`) ; il reste sur la sonde | opérateur ou administrateur |
| `request_block_ip` | niveau 2 : le blocage temporaire d'une adresse publique | administrateur, avec son mot de passe |
| `request_unblock_ip` | niveau 2 : la levée d'un blocage | administrateur, avec son mot de passe |
| `request_workflow` | niveau 2 : un automatisme de la liste de l'administrateur, par son nom | administrateur, avec son mot de passe |
| `action_status` | lecture : où en est une demande | |
| `attack_chains` | lecture : les [chaînes d'attaque](chaines-attaque.md) de la période, ou celle d'un hôte (clé de licence `chains`) | |

Un outil de demande n'est proposé au modèle que si son action figure dans `MCP_ACTIONS_ALLOW`.

L'alerte se désigne par son Community ID, ou par ses adresses source et destination (et son
horodatage s'il est connu). Avec la pseudonymisation (`MCP_REDACT=internal`), le modèle donne des
alias ; la demande garde les adresses réelles, et c'est elles que voit la personne qui valide.

Un brouillon de ticket part vers ServiceNow ou Jira par la [synchronisation habituelle](itsm-setup.md),
pas au moment de la validation.

États d'une demande : en attente, refusée, expirée, exécutée, en échec.

## Niveau 2 : les actions sur le réseau

Ces trois actions modifient le filtrage ou déclenchent un traitement hors de la sonde. Elles restent
fermées tant que `MCP_ACTIONS_ALLOW` ne les nomme pas : `block_ip`, `unblock_ip`, `workflow`.

Ce qui change par rapport au niveau 1 :

- seul un **administrateur** peut décider, y compris refuser ; l'opérateur voit la demande ;
- pour valider, l'administrateur **retape son mot de passe** ; un mot de passe faux laisse la demande
  en attente et s'inscrit au journal d'authentification ;
- la demande porte une étiquette rouge « niveau 2 : agit sur le réseau ».

### Blocage et déblocage

Le blocage passe par AutoBlock (`OCELLANE_AUTOBLOCK_URL`, jeton `AUTOBLOCK_WEBHOOK_SECRET`), comme un
blocage manuel : même durée (`BLOCK_DURATION_MIN`), même plafond par heure, même mode essai
(`AUTOBLOCK_DRY_RUN=true` simule, et la page le dit avant la validation). Le portail ne pose aucune
règle lui-même.

Une demande de blocage est refusée d'emblée pour :

- une adresse interne, réservée, de liaison locale ou de diffusion ;
- une adresse de `AUTOBLOCK_ALLOWLIST` ;
- la sonde (`OCELLANE_PUBLIC_URL`), la console du parc, et les adresses de `MCP_ACTIONS_PROTECT`.

Le contrôle est refait au moment de l'exécution, et AutoBlock applique en plus sa propre liste.
Avant de valider, la page affiche le nombre d'alertes des dernières 24 heures qui impliquent
l'adresse, leurs signatures, et un avertissement si aucune ne la concerne.

AutoBlock n'agit que sur le trafic adressé à la sonde elle-même : ce blocage ne protège pas les
autres machines du réseau.

### Automatismes

L'administrateur déclare les automatismes que le modèle peut demander :

```bash
MCP_ACTIONS_WORKFLOWS=isoler-poste=https://n8n.exemple.fr/webhook/abc,prevenir-astreinte=https://n8n.exemple.fr/webhook/def
```

Le modèle ne donne qu'un nom. Un nom hors liste est refusé ; il ne peut fournir ni adresse ni
contenu. À la validation, le portail appelle l'adresse déclarée avec trois champs : l'identifiant de
la demande, le nom de l'automatisme et le nom de la personne qui a validé. Le motif du modèle n'est
pas transmis. Une redirection n'est pas suivie, et une réponse autre que 2xx compte comme un échec.

## Être prévenu d'une demande

Une demande expire en 30 minutes : sans notification, elle risque de passer inaperçue.

```bash
MCP_ACTIONS_WEBHOOK_URL=https://chat.exemple.fr/hooks/xxxx
```

À chaque demande acceptée, la sonde y envoie un message `{"text": "…"}` qui donne le type d'action,
son niveau et l'heure d'expiration. Il ne contient ni le motif, ni la cible, ni l'identifiant : rien
de ce que le modèle a écrit ne sort de la sonde par cette voie. Un rejet ne prévient personne. Si
l'adresse ne répond pas, la demande est enregistrée quand même.

## Commandes

```bash
make mcp-actions-status    # état des quatre verrous, demandes en attente, état du journal
make mcp-actions-verify    # contrôle la chaîne du journal ; code de retour 1 si elle est rompue
make mcp-actions-token     # affiche MCP_ACTIONS_TOKEN
```

`make mcp-actions-verify` se planifie (cron, supervision) : un code de retour différent de zéro
signale un journal modifié.

## Bornes

- 10 demandes par heure, 5 en attente au plus. Au-delà, l'outil répond par un refus.
- Le rôle lecture voit la page sans pouvoir décider.
- Une demande ne s'exécute qu'une fois.
- Un équipement ne peut pas être remis en « inconnu » ni renommé par cette voie, et un rapport de
  conformité exige la clé de licence `compliance`.
- Aucun outil ne modifie la configuration, les règles, les comptes ou la licence, et aucun ne prend de
  texte exécuté tel quel.

## Journal

`portal/data/mcp-actions.jsonl` reçoit une ligne par demande, par rejet, par décision, par exécution
et par expiration. Le fichier est en ajout seul et chaque ligne porte l'empreinte SHA-256 de la
précédente : une ligne modifiée ou retirée au milieu se voit, et la page l'affiche (« chaîne
rompue à la ligne N »).

| Ligne | Contenu |
|---|---|
| Demande | identifiant, action, paramètres réels, motif, expiration, canal, empreinte du jeton |
| Rejet | action et paramètres reçus, raison du rejet |
| Décision | validée ou refusée, par qui, son rôle, son commentaire |
| Exécution | réussite ou échec, résultat (dossier, ticket, équipement, rapport, adresse bloquée, automatisme), durée |

Les rejets sont le signal à surveiller : un modèle manipulé ou un jeton qui a fuité y laissent leur
trace. Le journal ne contient ni jeton ni mot de passe. Il est sauvegardé avec `portal/data`. Les
appels eux-mêmes restent tracés dans `portal/data/mcp.log`.

## Limites connues

- La chaîne d'empreintes ne détecte pas la suppression des dernières lignes du fichier.
- L'adresse du client MCP n'est pas enregistrée : le journal garde le canal (`http` ou `stdio`) et
  l'empreinte du jeton.
- La sécurité repose sur l'attention de la personne qui valide.
- Un blocage en IPv6 dépend de ce qu'AutoBlock sait poser ; son refus est rendu tel quel.

## Code

- `pro/ocellane_pro/mcp_actions.py` : verrous, file des demandes, décision, exécution, journal, outils.
- `portal/mcp_server.py` : `extension_endpoint` et `TwoEndpoints`, le second point d'accès.
- `portal/tests/test_pro_mcp_actions.py`.
