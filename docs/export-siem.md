# Export des alertes vers un SIEM (édition Pro)

L'édition Pro transmet les alertes de la sonde au SIEM ou au SOC qui surveille déjà le client :
chaque alerte Suricata ou Snort part en **syslog** (RFC 5424), de préférence chiffrée en **TLS**,
au format **CEF** ou **JSON**. Le SOC la reçoit avec sa gravité, ses adresses et ports, la règle
qui l'a levée et, quand elle est connue, sa tactique et sa technique MITRE ATT&CK.

Les journaux bruts restent sur la sonde : seules les alertes partent.

## Mise en route

1. Demander au SOC l'adresse et le port de son collecteur syslog, le transport accepté (TLS,
   TCP ou UDP), le format attendu (CEF ou JSON) et, en TLS, l'autorité qui a signé son
   certificat (fichier PEM).
2. Renseigner `.env`, par exemple :

   ```bash
   SIEM_HOST=collecteur.soc.exemple.fr
   SIEM_PROTOCOL=tls            # port 6514 par défaut
   SIEM_FORMAT=cef
   SIEM_CA_FILE=/etc/ocellane/siem-ca.pem
   ```

3. Redémarrer le portail, ouvrir la page **Export SIEM** (menu *Sécurité*) et cliquer
   **Envoyer un message de test** (administrateur). Le résultat s'affiche : message parti, ou la
   cause de l'échec (nom introuvable, connexion refusée, certificat refusé, pas de réponse). Le
   test marche avant l'activation : il sert à régler la connexion.
4. Faire confirmer par le SOC la réception du message de test (`msgid` = `test`, gravité basse,
   texte « Message de test Ocellane »).
5. Activer : `SIEM_EXPORT=on`, puis redémarrer le portail.

En ligne de commande, sur la sonde :

```bash
cd portal && PYTHONPATH=../pro python3 -m ocellane_pro.siem_export test     # message de test
cd portal && PYTHONPATH=../pro python3 -m ocellane_pro.siem_export status   # état et dernière erreur
```

(Avec `OCELLANE_PRO_PATH`, remplacer `../pro` par ce chemin.)

## Réglages

| Variable | Défaut | Rôle |
|---|---|---|
| `SIEM_EXPORT` | `off` | `on` pour envoyer les alertes |
| `SIEM_HOST` | — | adresse du collecteur syslog du SIEM |
| `SIEM_PROTOCOL` | `tls` | `tls` (RFC 5425), `tcp` (RFC 6587) ou `udp` (RFC 5426) |
| `SIEM_PORT` | `6514` en TLS, `514` sinon | port du collecteur |
| `SIEM_FORMAT` | `cef` | `cef` ou `json` |
| `SIEM_CA_FILE` | autorités du système | autorité (PEM) qui a signé le certificat du SIEM |
| `SIEM_CLIENT_CERT`, `SIEM_CLIENT_KEY` | — | certificat client, si le SIEM authentifie les sondes |
| `SIEM_TLS_VERIFY` | `true` | `false` coupe la vérification du certificat : pour un essai seulement |
| `SIEM_MIN_SEVERITY` | `3` | `1` = alertes hautes seulement, `2` = hautes et moyennes, `3` = toutes |
| `SIEM_FACILITY` | `local4` | facility syslog (`local0` à `local7`, ou un nombre de 0 à 23) |
| `SIEM_FRAMING` | `octet` | cadrage TCP/TLS : `octet` (longueur devant chaque message, imposé en TLS par la RFC 5425) ou `lf` (un message par ligne) |
| `SIEM_HOSTNAME` | nom de la machine | nom de la sonde dans le message (champ HOSTNAME, `dvchost` en CEF) |
| `SIEM_INTERVAL_SECONDS` | `60` | intervalle entre deux passages |
| `SIEM_LAG_SECONDS` | `60` | une alerte part au plus tôt ce délai après son heure, le temps qu'elle soit indexée |
| `SIEM_BATCH` | `500` | alertes envoyées au plus par passage |
| `SIEM_FIRST_HOURS` | `0` | à la première activation, heures d'alertes passées à envoyer aussi |
| `SIEM_BACKLOG_HOURS` | `24` | retard maximal rattrapé après une panne du SIEM |
| `SIEM_TIMEOUT_SECONDS` | `10` | délai de connexion et d'envoi |

Le portail relit ces variables à chaque passage.

## Garanties

- **Rien ne se perd pendant une panne du SIEM.** Le portail retient la dernière alerte envoyée
  (`portal/data/siem-export/state.json`) et n'avance qu'après un envoi réussi. Au retour du SIEM,
  le retard est rattrapé, `SIEM_BATCH` alertes par passage, jusqu'à `SIEM_BACKLOG_HOURS` en
  arrière. Au-delà, les plus anciennes ne partent pas et la page le signale.
- **Pas de doublon en marche normale.** Après une coupure au milieu d'un envoi, quelques alertes
  peuvent partir deux fois. Chacune porte un identifiant stable (`externalId` en CEF, `event.id` en
  JSON) qui permet au SIEM de les dédoublonner.
- **Un seul envoi à la fois.** Un verrou de fichier empêche le portail et la ligne de commande
  d'envoyer en même temps.
- **En UDP, aucune preuve de réception.** Un message de test « envoyé » en UDP peut ne jamais
  arriver : à réserver aux collecteurs qui n'acceptent rien d'autre, et à vérifier côté SIEM.

## Format des messages

Chaque alerte est une ligne syslog RFC 5424 :

```
<PRI>1 2026-12-15T09:00:00.123Z sonde-01 ocellane 1234 alert - <message CEF ou JSON>
```

`PRI` = facility × 8 + gravité syslog. Gravité de l'alerte → gravité syslog et CEF :

| Alerte | Syslog | CEF |
|---|---|---|
| haute (1) | 2, critique | 9 |
| moyenne (2) | 4, avertissement | 6 |
| basse (3) | 5, notice | 3 |

### CEF

```
CEF:0|Ocellane|Ocellane|2.2.0|suricata:2010935|ET SCAN Suspicious inbound to MSSQL port 1433|6|rt=1797325200123 externalId=suricata-Hk2… dvchost=sonde-01 cat=Potentially Bad Traffic src=10.0.0.5 spt=51000 dst=10.0.0.20 dpt=1433 proto=TCP cs1Label=engine cs1=suricata cs2Label=mitreTactic cs2=Discovery cs3Label=mitreTechnique cs3=T1046 cs4Label=communityId cs4=1:… cn1Label=ocellaneSeverity cn1=2
```

| Champ | Contenu |
|---|---|
| Signature ID | `moteur:identifiant de la règle` (SID) |
| Name | intitulé de la règle |
| `rt` | heure de l'alerte (millisecondes depuis 1970, UTC) |
| `externalId` | identifiant stable de l'alerte |
| `dvchost` | nom de la sonde |
| `cat` | catégorie de la règle |
| `src`, `spt`, `dst`, `dpt`, `proto` | adresses, ports et transport |
| `cs1` (`engine`) | moteur : `suricata` ou `snort` |
| `cs2` / `cs5` (`mitreTactic` / `mitreTacticId`) | tactique MITRE ATT&CK, nom et identifiant (TA00xx) |
| `cs3` / `cs6` (`mitreTechnique` / `mitreTechniqueName`) | technique MITRE ATT&CK, identifiant (Txxxx) et nom |
| `cs4` (`communityId`) | Community ID du flux, pour retrouver la connexion dans les journaux |
| `cn1` (`ocellaneSeverity`) | gravité de l'alerte (1 à 3) |

Un champ sans valeur est omis, avec son libellé.

### JSON

Champs nommés comme l'Elastic Common Schema (ECS), pour une ingestion sans transformation :

```json
{"@timestamp":"2026-12-15T09:00:00.123Z",
 "event":{"kind":"alert","module":"ocellane","dataset":"ocellane.suricata","id":"suricata-Hk2…","severity":2,
          "category":["intrusion_detection"],"type":["info"]},
 "rule":{"id":"2010935","name":"ET SCAN Suspicious inbound to MSSQL port 1433","category":"Potentially Bad Traffic"},
 "source":{"ip":"10.0.0.5","port":51000},"destination":{"ip":"10.0.0.20","port":1433},
 "network":{"community_id":"1:…","transport":"tcp"},
 "threat":{"framework":"MITRE ATT&CK","tactic":{"name":"Discovery"},"technique":{"id":"T1046"}},
 "observer":{"hostname":"sonde-01","vendor":"Ocellane","product":"Ocellane","version":"2.2.0","type":"ids"},
 "ocellane":{"engine":"suricata","severity_label":"moyenne"}}
```

(Présenté ici sur plusieurs lignes ; envoyé sur une seule.)

## Vérifier sans SIEM

Pour un essai, un simple écouteur sur une autre machine suffit :

```bash
# TCP
nc -lk 5514
# TLS, avec un certificat de test (le portail doit connaître son autorité : SIEM_CA_FILE)
openssl s_server -accept 6514 -cert siem.crt -key siem.key -quiet
```

puis `SIEM_HOST=<cette machine>`, `SIEM_PROTOCOL=tcp` et `SIEM_PORT=5514` (ou `tls` et `6514`),
et le bouton **Envoyer un message de test**.

## Page Export SIEM et page Statut

La page **Export SIEM** (`/siem`) montre la configuration lue dans `.env`, ce qui empêche l'envoi,
le nombre d'alertes envoyées, l'heure jusqu'à laquelle tout est parti, les derniers passages et
l'aperçu du message de la dernière alerte. Elle est lisible par tous les comptes ; le message de
test et l'envoi immédiat sont réservés aux administrateurs. Quand l'export est activé, la page
**Statut** affiche une ligne *Export SIEM* : destination, dernier envoi réussi, ou erreur.

API (session du portail) : `GET /api/siem/status`, `POST /api/siem/test`, `POST /api/siem/run`.

Licence : clé `siem` (`docs/licence.md`).
