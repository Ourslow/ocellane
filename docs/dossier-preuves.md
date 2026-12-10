# Dossier de preuves (édition Pro)

La loupe d'une alerte montre ses preuves à l'écran (voir [Vérifier une alerte](alerts.md#vérifier-une-alerte)).
L'édition Pro les fige dans un fichier unique, à transmettre à un prestataire, à un assureur, à une
autorité ou à joindre à un ticket : le destinataire peut vérifier que rien n'a été modifié depuis
la sonde.

## Créer un dossier

- **Une alerte** : pages *Alertes IDS* ou *Incidents*, loupe de l'alerte, bouton **Exporter le dossier**.
- **Un incident entier** : page *Incidents*, détail de l'incident, bouton **Exporter le dossier de preuves**.
  Les dix premières alertes sont détaillées ; les journaux bruts et la capture couvrent toute la fenêtre
  de l'incident.

Cocher **Créer un ticket** ajoute un ticket local qui porte le dossier en pièce jointe (voir plus bas).
Les dossiers créés restent listés sur la page *Dossiers de preuves* (`/evidence`), avec leur auteur,
leur taille et leur empreinte. Le rôle lecture ne peut pas en créer.

Par API : `POST /api/evidence/pack` avec `{"items": [{"cid": "…"}]}` ou
`{"items": [{"src": "…", "dst": "…", "ts": "…"}]}`, et `"ticket": true` pour le ticket.

## Contenu de l'archive

| Fichier | Contenu |
|---|---|
| `LISEZMOI.txt` | contenu du dossier et commandes de vérification |
| `resume.pdf` | résumé lisible : flux, alertes, journaux liés, activité de la paire d'hôtes. `resume.html` si `wkhtmltopdf` n'est pas installé sur la sonde |
| `preuves.json` | les mêmes données, exploitables par un outil |
| `journaux/zeek.ndjson`, `suricata.ndjson`, `snort.ndjson` | documents bruts tels qu'ils sont indexés, un par ligne : même Community ID, même connexion Zeek, même paire d'hôtes sur ± 5 minutes |
| `capture.pcap` | paquets de la fenêtre, si la capture complète est active (option `arkime`, voir [profils](profils.md)) |
| `SHA256SUMS` | empreinte SHA-256 de chaque fichier |
| `SHA256SUMS.sig` | signature Ed25519 de `SHA256SUMS` par la clé de la sonde |
| `cle-publique.pem` | clé publique de la sonde |

Si la capture ne peut pas être jointe, le dossier est créé quand même et `LISEZMOI.txt` en donne la
raison : capture non active, aucun paquet sur la fenêtre, capture de plus de `EVIDENCE_PCAP_MAX_MB`
(200 Mo par défaut, réglable dans `.env`), ou service de capture protégé par une authentification
(`ARKIME_AUTH_MODE=form`) que le portail ne franchit pas.

## Vérifier un dossier

```bash
unzip ocellane-preuves-20261210-081500-a1b2c3.zip -d dossier && cd dossier
sha256sum -c SHA256SUMS
openssl pkeyutl -verify -pubin -inkey cle-publique.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
```

La première commande prouve que chaque fichier correspond à son empreinte, la seconde que la liste
des empreintes a été signée par la clé jointe (OpenSSL 3). Reste à s'assurer que cette clé est bien
celle de la sonde : son empreinte figure dans `LISEZMOI.txt` et sur la page *Dossiers de preuves* du
portail ; les deux doivent être identiques.

La clé de signature est créée avec le premier dossier, dans `portal/data/evidence-signing.pem`
(lecture réservée au compte du portail). Elle ne quitte pas la sonde et fait partie de la sauvegarde
de `portal/data/`. La remplacer change l'empreinte : les anciens dossiers restent vérifiables avec
la clé publique qu'ils contiennent, mais plus par comparaison avec la page du portail.

La signature atteste l'état des données sur la sonde au moment de l'export. Ce n'est pas un
horodatage qualifié : pour une date opposable à un tiers, faire horodater l'archive par un
prestataire de confiance.

## Joindre le dossier à un ticket

Avec **Créer un ticket**, le portail écrit un ticket dans `tickets/drafts/` (même format que les
tickets automatiques) avec deux champs de plus :

```yaml
attachment: "evidence/ocellane-preuves-20261210-081500-a1b2c3.zip"
attachment_sha256: "…"
```

La synchronisation ITSM crée le ticket dans ServiceNow ou Jira, puis y envoie l'archive en pièce
jointe (voir [itsm-setup.md](itsm-setup.md)). Elle n'envoie que des fichiers du dossier `evidence/`,
et seulement si leur empreinte est celle du ticket. Si l'envoi de la pièce jointe échoue, il est
retenté au passage suivant sans recréer le ticket.

## Conservation

Les archives sont dans `evidence/` à la racine de l'installation, avec un index `index.json`.
L'historique garde les 200 derniers dossiers ; les plus anciens sont supprimés. Avec des
captures jointes, prévoir l'espace disque correspondant (au plus `EVIDENCE_PCAP_MAX_MB` par dossier). Un dossier contient
des adresses, des noms d'hôtes et éventuellement des paquets : le traiter comme une donnée sensible.
