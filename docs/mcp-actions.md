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
| Liste d'actions | `MCP_ACTIONS_ALLOW=evidence,ticket` | vide |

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
| `action_status` | lecture : où en est une demande | |

L'alerte se désigne par son Community ID, ou par ses adresses source et destination (et son
horodatage s'il est connu). Avec la pseudonymisation (`MCP_REDACT=internal`), le modèle donne des
alias ; la demande garde les adresses réelles, et c'est elles que voit la personne qui valide.

Un brouillon de ticket part vers ServiceNow ou Jira par la [synchronisation habituelle](itsm-setup.md),
pas au moment de la validation.

États d'une demande : en attente, refusée, expirée, exécutée, en échec.

## Bornes

- 10 demandes par heure, 5 en attente au plus. Au-delà, l'outil répond par un refus.
- Le rôle lecture voit la page sans pouvoir décider.
- Une demande ne s'exécute qu'une fois.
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
| Exécution | réussite ou échec, résultat (dossier, ticket), durée |

Les rejets sont le signal à surveiller : un modèle manipulé ou un jeton qui a fuité y laissent leur
trace. Le journal ne contient ni jeton ni mot de passe. Il est sauvegardé avec `portal/data`. Les
appels eux-mêmes restent tracés dans `portal/data/mcp.log`.

## Limites connues

- La chaîne d'empreintes ne détecte pas la suppression des dernières lignes du fichier.
- L'adresse du client MCP n'est pas enregistrée : le journal garde le canal (`http` ou `stdio`) et
  l'empreinte du jeton.
- La sécurité repose sur l'attention de la personne qui valide.
- Pas encore d'actions sur le réseau (blocage d'une adresse, automatismes) ni de notification à
  l'arrivée d'une demande.

## Code

- `pro/ocellane_pro/mcp_actions.py` : verrous, file des demandes, décision, exécution, journal, outils.
- `portal/mcp_server.py` : `extension_endpoint` et `TwoEndpoints`, le second point d'accès.
- `portal/tests/test_pro_mcp_actions.py`.
