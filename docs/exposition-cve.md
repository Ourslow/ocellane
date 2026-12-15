# Exploits et vulnérabilités (CVE)

Une alerte d'exploit dit qu'on a **tenté** d'exploiter une vulnérabilité contre un équipement. Elle ne
dit pas si l'équipement est vulnérable. Une sonde qui remonte cent tentatives contre un serveur à jour
noie la seule qui compte : celle qui vise un serveur réellement exposé.

- **Édition Community** : chaque alerte affiche la CVE visée.
- **Édition Pro** : la sonde croise cette CVE avec les versions qu'elle a vues sur l'équipement visé et
  dit s'il est réellement exposé.

## La CVE de chaque alerte (Community)

La page *Alertes IDS* affiche sous la signature un badge par CVE visée, qui ouvre la fiche publique de
la vulnérabilité. La CVE est aussi dans l'API (`/api/alerts`, champs `cves` et `cve_source`) et dans
l'export CSV (colonne `cves`).

La sonde la lit à trois endroits, du plus sûr au moins sûr (`cve_source`) :

| Source | D'où vient la CVE |
| --- | --- |
| `règle` | les métadonnées de la règle Suricata (`metadata: cve CVE_2021_41773`), recopiées dans l'EVE |
| `index` | l'index des règles installées (`reference:cve,…`), par numéro de règle (SID) |
| `signature` | l'identifiant écrit dans le nom de la signature (« … (CVE-2021-44228) ») |

**Index des règles.** Le JSON d'alerte de Snort 3 ne recopie pas les références de la règle. Pour que
les alertes Snort (et les règles Suricata sans métadonnées `cve`) portent leur CVE, construisez l'index
à partir des règles réellement chargées par les moteurs :

```bash
make cve-index      # lit les règles des conteneurs et les règles maison → portal/data/cve/rules-index.json
```

Relancez-le après une mise à jour des règles. Il fonctionne hors ligne : les règles sont déjà sur la
sonde. Sans index, les CVE des métadonnées et des signatures restent affichées.

## Exposition réelle (édition Pro)

Page *Exposition aux exploits* (`/vulns`, menu Sécurité). Une ligne par couple *équipement interne
visé* et *CVE*, avec :

- le **verdict** et la priorité ;
- l'équipement (adresse et nom vu en DHCP) ;
- la CVE, son score CVSS et la mention **exploitée** si elle figure dans la liste des vulnérabilités
  activement exploitées (KEV), avec **rançongiciel** si elle a servi à des campagnes de rançongiciel ;
- **pourquoi** : la version vue et les versions touchées ;
- le nombre de tentatives, la dernière, les adresses qui attaquent.

Filtres : période (24 h à 30 j, 7 j par défaut), verdict. API : `/api/vulns` (`?host=` pour un
équipement).

### Les verdicts

La sonde connaît les logiciels d'un équipement par ce qui passe sur le réseau : bannières de serveur
HTTP (`Apache/2.4.49`), de serveur SSH (`OpenSSH_8.9p1`), etc. (journal `software.log` de Zeek, déjà
utilisé par l'inventaire). Elle compare ces versions aux versions touchées par la CVE.

| Verdict | Quand | Priorité |
| --- | --- | --- |
| **Exposé** | une version vue sur l'équipement est dans les versions touchées | *Urgent* si la CVE est activement exploitée, *Élevée* sinon |
| **À vérifier** | le logiciel visé n'est pas visible sur le réseau (bibliothèque comme Log4j, service chiffré), sa version n'est pas lisible, ou le catalogue ne connaît pas la CVE ou ses versions touchées | *À vérifier vite* si la CVE est activement exploitée |
| **Version corrigée** | le logiciel visé est vu, mais dans aucune version touchée | *Faible* : la tentative ne devrait pas aboutir |

**Versions de distribution.** Ubuntu, Debian, RHEL… corrigent souvent une faille sans changer le
numéro de version principal (`OpenSSH_8.9p1 Ubuntu-3ubuntu0.10` peut être corrigé). Quand la version
vue porte une marque de distribution, le verdict « exposé » le dit : vérifiez le paquet sur la machine.

**Ce que la sonde ne sait pas.** Un verdict « version corrigée » repose sur la bannière : un serveur
peut annoncer une version et en faire tourner une autre, ou masquer sa version. Le verdict aide à
trier, il ne remplace pas un audit de la machine.

Seules les alertes dont la **cible** est interne comptent (réseaux privés, ou `CHAINS_INTERNAL_NETS`
comme pour les chaînes d'attaque). Une tentative qui part d'un équipement interne vers l'extérieur
relève des chaînes d'attaque, pas de l'exposition.

### Le catalogue

Le catalogue local (`portal/data/cve/catalog.json`) contient, pour chaque CVE, les logiciels et
versions touchés, le score CVSS et l'appartenance à la liste KEV. Un **catalogue de base** livré avec
l'extension couvre quelques vulnérabilités souvent visées : la page sert dès l'installation, mais les
CVE récentes restent « à vérifier » tant que le catalogue n'est pas mis à jour. La page et la page
*Statut* signalent un catalogue de base seul ou vieux de plus de 30 jours.

**Sans accès Internet** (sonde isolée) : apportez les fichiers sur la sonde et importez-les depuis la
page (administrateur), ou en ligne de commande :

```bash
cd portal && PYTHONPATH=../pro python3 -m ocellane_pro.vuln_exposure import kev.json CVE-2024-6387.json …
cd portal && PYTHONPATH=../pro python3 -m ocellane_pro.vuln_exposure status
```

Formats reconnus automatiquement :

| Fichier | Apporte |
| --- | --- |
| liste KEV (`known_exploited_vulnerabilities.json`, publiée par la CISA, aussi sur GitHub `cisagov/kev-data`) | vulnérabilités activement exploitées, date d'ajout, usage par des rançongiciels, logiciel visé |
| réponse de l'API NVD 2.0 (`/rest/json/cves/2.0?cveId=…`) | versions touchées (CPE), score CVSS |
| enregistrement CVE JSON 5 (dépôt `CVEProject/cvelistV5`) | versions touchées déclarées par l'éditeur, score CVSS |
| `catalog.json` d'une autre sonde | tout le catalogue : une sonde connectée met à jour, les autres importent son fichier |

**En ligne, sur demande** : le bouton *Mettre à jour maintenant* (ou
`python3 -m ocellane_pro.vuln_exposure update`) télécharge la liste KEV, puis la fiche des CVE vues
dans les alertes du dernier mois dont les versions touchées sont inconnues (50 au plus par passage).
Rien d'autre ne sort de la sonde : ni adresse, ni nom d'équipement, seulement les identifiants CVE
demandés.

| Variable (`.env`) | Défaut | Rôle |
| --- | --- | --- |
| `CVE_FEED_AUTO` | `false` | `true` : mise à jour en ligne une fois par jour |
| `CVE_RECORD_SOURCE` | `nvd` | `nvd` (API NVD 2.0) ou `cve5` (enregistrements CVE JSON 5 sur GitHub) |
| `NVD_API_KEY` | — | clé gratuite de l'API NVD : sans elle, une fiche toutes les 6 secondes |
| `CVE_KEV_URL` | adresse officielle | miroir de la liste KEV (serveur interne, GitHub) |
| `CVE_NVD_URL` | adresse officielle | miroir de l'API NVD, avec `{cve}` à la place de l'identifiant |

**Logiciels reconnus.** Les noms vus sur le réseau sont rapprochés des produits des catalogues par une
table de correspondance (`SOFTWARE_ALIASES` dans `vuln_exposure.py`) : serveurs web (Apache httpd,
nginx, IIS, lighttpd, Tomcat, Jetty, GoAhead), SSH (OpenSSH, Dropbear), messagerie (Exim, Postfix),
FTP (vsftpd, ProFTPD), Samba, OpenSSL, MiniUPnPd, navigateurs, curl, Log4j. Un logiciel absent de la
table donne « à vérifier ».

Clé de licence : `vulns`.
