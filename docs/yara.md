# Analyse Yara des fichiers transférés

La sonde reconnaît les fichiers malveillants qui traversent le réseau : Zeek extrait les
fichiers transférés (téléchargements web, partages SMB, FTP, pièces jointes SMTP…), le service
`yara-scan` les passe aux règles Yara, et une correspondance devient une **alerte Ocellane**
comme une alerte Suricata ou Snort : page *Alertes IDS* (filtre *Yara*), rattachement MITRE
ATT&CK, preuves de l'alerte, incidents, et, en édition Pro, chaînes d'attaque, export SIEM et
dossier de preuves.

La fonction fait partie de l'édition Community et démarre avec tous les profils (`lite`,
`full`, `lab`).

## Fonctionnement

```
trafic ──► Zeek ──► /zeek/extract/<proto>-<id>      (fichiers des types visés, 20 Mio au plus)
            └────► files.log (champ extracted)
                        │
                        ▼
                    yara-scan ──► règles yara/rules/ ──► alerts.json (format EVE)
                        │                                   │
                        ├─ efface le fichier analysé        └─ Filebeat ──► index yara-AAAA.MM.JJ
                        └─ garde en quarantaine compressée            │
                           les seuls fichiers reconnus                ▼
                                                          portail (alertes, ATT&CK, preuves…)
```

- **Types extraits** (`zeek/scripts/file-extract.zeek`) : exécutables Windows, Linux et macOS,
  scripts (shell, PowerShell par leur contenu, JavaScript, Python, Perl, PHP, HTA), documents
  Office et RTF, PDF, archives (ZIP, RAR, 7z, gzip, ISO, CAB, JAR). Les autres fichiers (images,
  pages web, vidéos…) ne sont pas extraits.
- **Archives ZIP** et documents Office récents (qui sont des ZIP) : chaque membre est analysé,
  jusqu'à 50 membres et 50 Mio décompressés ; les membres chiffrés sont ignorés.
- **Trafic chiffré** : un fichier téléchargé en HTTPS n'est pas visible par la sonde (sauf
  derrière un proxy qui déchiffre et recopie le trafic). L'analyse porte sur HTTP, SMB, FTP,
  SMTP et les autres protocoles en clair que Zeek reconnaît.
- **Sens du transfert** : l'alerte va de l'émetteur du fichier (le serveur pour un
  téléchargement) vers son destinataire. Le Community ID est celui de la connexion, ce qui relie
  l'alerte au flux Zeek et aux alertes des autres moteurs.

## Ce que contient une alerte Yara

| Champ | Contenu |
|---|---|
| `alert.signature` | `YARA <règle> — <description>` |
| `alert.signature_id` | SID de la règle : 3000001-3000999 pour les règles maison, identifiant stable 3100000-3999999 calculé depuis le nom pour une règle tierce |
| `alert.severity` | 1 haute (règle tierce sans gravité déclarée), 2 moyenne, 3 basse |
| `alert.metadata` | technique et tactique ATT&CK déclarées par la règle |
| `file.*` | nom, membre de l'archive, type MIME, protocole, taille, empreintes MD5 / SHA-1 / SHA-256, `truncated` si le fichier dépassait la taille extraite, `quarantined` |
| `yara.*` | règle, espace de noms (fichier de règles), étiquettes, chaînes reconnues (identifiant et position, jamais le contenu) |

Le rattachement ATT&CK suit [mitre-attack.md](mitre-attack.md) : la règle fait foi quand elle
déclare sa technique ; une règle tierce sans métadonnées est rattachée par déduction à
*Ingress Tool Transfer* (T1105, un outil malveillant a été transféré), marquée « ≈ ».

La page *Zeek* affiche aussi les fichiers reconnus des 7 derniers jours, à côté des fichiers
suspects vus dans `files.log`.

## Règles

Le service lit tout `yara/rules/` (fichiers `.yar` et `.yara`, sous-répertoires compris) et
recharge seul les règles quand elles changent, sans redémarrage. Un fichier qui ne compile pas
est écarté et signalé dans le journal du service, sans bloquer les autres.

| Répertoire | Contenu | Suivi par git |
|---|---|---|
| `yara/rules/ocellane/` | règles maison (AGPL v3), SID 3000001-3000999 | oui |
| `yara/rules/vendor/<source>/` | règles tierces téléchargées par `make yara-update` | non |
| `yara/rules/local/` | vos règles ([README](../yara/rules/local/README.md)) | non |

### Règles maison

| SID | Règle | Technique ATT&CK |
|---|---|---|
| 3000001 | Fichier de test antivirus EICAR | — (contrôle du fonctionnement) |
| 3000002 | Commande PowerShell encodée | T1059.001 |
| 3000003 | Document Office à macro automatique et appel système | T1566.001 |
| 3000004 | PDF qui lance du JavaScript ou une commande | T1204.002 |
| 3000005 | Webshell PHP | T1505.003 |
| 3000006 | Application HTA qui lance des commandes | T1218.005 |
| 3000007 | Exécutable à double extension (`facture.pdf.exe`) | T1036.007 |
| 3000008 | Logiciel de minage | T1496 |
| 3000009 | Script de shell inversé | T1059.004 |

Ces règles sont des heuristiques génériques : elles signalent des comportements, pas des
familles de logiciels malveillants. Les règles tierces apportent la reconnaissance des familles.

### Règles tierces et licences

`make yara-update` (lancé aussi par `install.sh` et `scripts/upgrade.sh`) télécharge chaque
source de `yara/sources.conf`, vérifie que sa **licence déclarée est compatible avec l'AGPL v3**
(MIT, BSD, ISC, Apache-2.0, CC0, GPL-3.0, AGPL-3.0), compile les règles, puis remplace le jeu
précédent d'un seul coup ; une source en échec (réseau, archive, aucune règle valide) laisse
l'ancien jeu en place. La licence de la source et l'origine de l'archive (adresse, empreinte
SHA-256, date) sont copiées dans `yara/rules/vendor/<source>/LICENSE` et `SOURCE`.

Source fournie : les règles publiques de ReversingLabs (licence MIT), plus d'une centaine de
règles de familles connues (rançongiciels, chevaux de Troie, voleurs d'identifiants, exploits). Les jeux sous GPL-2.0
seule, sous Elastic License ou réservés à un usage non commercial ne sont pas acceptés.

Pour une mise à jour régulière, ajoutez une tâche planifiée :

```bash
30 6 * * 1 /opt/ocellane/scripts/update-yara-rules.sh
```

Contrôler les règles en place (compilation dans l'image du service) :

```bash
make yara-check
```

### Écrire une règle

Métadonnées reconnues (toutes facultatives) : `description`, `severity` (1 à 3), `sid`,
`mitre_technique`, `mitre_tactic` (nom anglais de la tactique), `category`, `reference`.
Variables externes disponibles dans la condition : `filename` (nom annoncé par le protocole,
ou nom du membre d'une archive), `mime_type`, `source` (`HTTP`, `SMB`, `FTP`, `SMTP`…).

```yara
rule Local_Facture_Piegee
{
    meta:
        description = "Fausse facture qui télécharge un exécutable"
        severity = 1
        mitre_technique = "T1566.001"
        mitre_tactic = "Initial Access"
    strings:
        $a = "URLDownloadToFile" nocase
    condition:
        filename matches /facture/i and $a
}
```

Tester une règle sur un fichier, sans passer par le réseau :

```bash
docker compose run --rm --no-deps -v "$PWD/echantillon:/e:ro" yara-scan \
  python yara_scan.py --scan /e/fichier.bin
```

## Bornes et données

L'extraction copie sur disque des fichiers échangés par les utilisateurs : elle est bornée et
n'en garde que le strict nécessaire.

| Réglage (`.env`) | Défaut | Rôle |
|---|---|---|
| `OCELLANE_FILE_EXTRACT` | `true` | `false` coupe toute extraction (Zeek) |
| `OCELLANE_EXTRACT_MAX_BYTES` | 20 Mio | taille extraite par fichier ; au-delà, seul le début est analysé (`truncated`) |
| `YARA_SPOOL_MAX_MB` | 2048 | fichiers en attente d'analyse ; au-delà, les plus anciens sont effacés sans analyse |
| `YARA_ORPHAN_MINUTES` | 60 | un fichier extrait jamais annoncé par `files.log` est effacé après ce délai |
| `YARA_KEEP_MATCHES` | `true` | garde une copie des fichiers reconnus ; `false` n'en garde aucun |
| `YARA_QUARANTINE_MAX_MB` | 1024 | taille de la quarantaine ; les plus anciens partent d'abord |
| `YARA_QUARANTINE_DAYS` | 14 | durée de conservation en quarantaine |
| `YARA_DEDUP_MINUTES` | 60 | une même correspondance (fichier, règle, destinataire) n'alerte qu'une fois sur la période |

- **Un fichier non reconnu est effacé dès son analyse** : rien n'est conservé.
- **Quarantaine** : volume `yara-data`, `quarantine/<sha256>.bin.gz` (compressé, droits 0600,
  non exécutable tel quel) et `<sha256>.json` (nom, protocole, règles). Pour l'examiner :
  `docker compose cp yara-scan:/var/lib/ocellane-yara/quarantine/<sha256>.bin.gz .` puis
  l'ouvrir uniquement dans un environnement d'analyse isolé.
- **État du service** : `docker compose exec yara-scan cat /var/lib/ocellane-yara/status.json`
  (fichiers analysés, correspondances, fichiers effacés faute de place, règles chargées et
  écartées). `make health` contrôle que le conteneur tourne.
- Le service n'a **aucun accès réseau** (`network_mode: none`), aucune capacité système, et
  sa mémoire est bornée à 768 Mo.
- Les alertes suivent la rétention des événements (`ES_RETENTION_DAYS`, index `yara-*`).

## Vérifier le fonctionnement

1. Servez sur le réseau observé un fichier de test EICAR dans une archive ZIP (le fichier
   EICAR seul est du texte, non extrait), par exemple depuis un poste :
   `python3 -m http.server 8080` dans un répertoire qui contient `eicar.zip`.
2. Téléchargez-le en HTTP depuis un autre poste.
3. Une alerte *YARA Ocellane_EICAR_Test_File* (gravité basse) apparaît en moins d'une minute
   dans *Alertes IDS* avec le filtre *Yara*.

Le rejeu d'une capture par `replay-pcap.sh` écrit ses journaux Zeek à part et ne passe pas par
`yara-scan` : pour un fichier précis, utilisez `yara_scan.py --scan` (ci-dessus).

## Déploiement en deux machines

`yara-scan` tourne sur la machine des moteurs (`docker-compose.sensors.yml`), à côté de Zeek,
dont il partage les volumes ; Filebeat envoie ses alertes à Elasticsearch sur la machine des
données. Rien à faire de plus.
