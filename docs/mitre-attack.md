# Rattachement MITRE ATT&CK

Chaque alerte d'Ocellane porte une **tactique** et une **technique** du référentiel MITRE ATT&CK Enterprise, quelle que soit sa source : règles Snort et Suricata, notices Zeek, détections beacon-detect, règles Yara sur les fichiers extraits ([yara.md](yara.md)), règles d'alerte Grafana. Un analyste lit tout de suite ce que l'alerte veut dire dans une attaque (« Mouvement latéral, T1021.002 partages SMB »), et la page **Couverture ATT&CK** montre ce que la sonde sait voir.

## Où le voir

| Endroit | Ce qui apparaît |
|---|---|
| Portail, **Alertes** | badge « tactique · technique » sur chaque alerte, lien vers la matrice ; export CSV avec `mitre_tactic`, `mitre_tech`, `mitre_tech_name`, `mitre_source` |
| Portail, **Couverture ATT&CK** (`/attack`) | matrice des 14 tactiques : techniques couvertes par une détection d'Ocellane, et alertes observées sur la plage choisie |
| API | `GET /api/attack/coverage` (même contenu en JSON) ; `/api/alerts` renvoie les champs `mitre_*` |
| Serveur MCP | outil `attack_coverage` ; `search_alerts` donne « tactique · technique » par signature |
| Elasticsearch | Suricata : `alert.metadata.mitre_*` (règles maison et règles tierces qui les portent) ; beacon-detect : `mitre_tactic`, `mitre_technique` |
| Grafana | labels `mitre_tactic` et `mitre_technique` des règles d'alerte, repris dans le message Slack |

## Comment une alerte est rattachée

Trois niveaux, du plus sûr au moins sûr. Le champ `mitre_source` de l'alerte dit lequel a servi.

1. **`règle`** : la règle porte la tactique et la technique dans ses métadonnées (format des règles ET : `mitre_tactic_name`, `mitre_technique_id`). Elle fait foi.
2. **`catalogue`** : la détection est une détection d'Ocellane (SID maison, notice Zeek, type de balise, règle Grafana), rattachée dans `portal/ocellane/attack.py`. Snort 3 ne restitue pas les métadonnées dans `alert_json` : ses règles maison sont rattachées ainsi, par SID.
3. **`déduit`** : règle tierce sans métadonnées, rattachée par sa classe (`network-scan` → T1046, `web-application-attack` → T1190, `attempted-dos` → T1499…) ou la famille de sa signature (`ET SCAN`, `ET TOR`, `ET DOS`…). C'est une approximation : le badge porte « ≈ » et un trait pointillé.

Une alerte que rien ne rattache reste sans tactique, plutôt qu'avec une tactique fausse. Les contrôles d'hygiène (TLS obsolète, certificat expiré, pic d'alertes, anomalie de volume) sont volontairement hors ATT&CK et listés à part sur la page de couverture.

## Détections d'Ocellane

**Snort**

| Détection | Clé | Tactique | Technique |
|---|---|---|---|
| Balayage ICMP interne | `1000001` | Découverte (TA0007) | T1018 Découverte des hôtes distants |
| Force brute SSH | `1000002` | Accès aux identifiants (TA0006) | T1110.001 Devinette de mots de passe |
| Requêtes DNS vers un TLD suspect (.xyz) | `1000003` | Commande et contrôle (TA0011) | T1071.004 Canal sur DNS |
| Requêtes DNS vers un TLD suspect (.info) | `1000004` | Commande et contrôle (TA0011) | T1071.004 Canal sur DNS |
| Requêtes DNS vers un TLD suspect (.top) | `1000005` | Commande et contrôle (TA0011) | T1071.004 Canal sur DNS |
| Requêtes DNS vers un TLD suspect (.biz) | `1000006` | Commande et contrôle (TA0011) | T1071.004 Canal sur DNS |
| Identifiants en clair sur HTTP | `1000007` | Accès aux identifiants (TA0006) | T1040 Écoute du réseau |
| Gros envoi sortant (exfiltration possible) | `1000008` | Exfiltration (TA0010) | T1048 Exfiltration par un autre protocole |
| Connexions vers des ports non standard | `1000009` | Commande et contrôle (TA0011) | T1571 Port non standard |
| User-Agent d'outil en ligne de commande | `1000010` | Commande et contrôle (TA0011) | T1071.001 Canal sur HTTP(S) |
| Balayage ICMP depuis l'extérieur | `1000011` | Reconnaissance (TA0043) | T1595.001 Balayage de plages d'adresses |
| Réponses ICMP sortantes en volume | `1000012` | Reconnaissance (TA0043) | T1595.001 Balayage de plages d'adresses |
| Nouveaux flux TCP vers le serveur surveillé | `1000013` | Reconnaissance (TA0043) | T1595 Balayage actif |
| Requêtes HTTP en volume vers le serveur surveillé | `1000014` | Reconnaissance (TA0043) | T1595 Balayage actif |
| Tentatives SSH vers le serveur surveillé | `1000015` | Accès aux identifiants (TA0006) | T1110.001 Devinette de mots de passe |
| Balayage de ports du serveur surveillé | `1000016` | Reconnaissance (TA0043) | T1595 Balayage actif |
| SYN flood vers HTTP | `1000017` | Impact (TA0040) | T1499.001 Saturation du système (SYN flood) |

**Suricata**

| Détection | Clé | Tactique | Technique |
|---|---|---|---|
| Balayage ICMP depuis l'extérieur | `2000001` | Reconnaissance (TA0043) | T1595.001 Balayage de plages d'adresses |
| Force brute SSH | `2000002` | Accès aux identifiants (TA0006) | T1110.001 Devinette de mots de passe |
| Tunnel DNS possible (requêtes longues) | `2000003` | Commande et contrôle (TA0011) | T1071.004 Canal sur DNS |
| TLS 1.0 obsolète | `2000004` | hygiène, hors ATT&CK | — |
| TLS 1.1 obsolète | `2000005` | hygiène, hors ATT&CK | — |
| Mot de passe en clair dans un POST HTTP | `2000006` | Accès aux identifiants (TA0006) | T1040 Écoute du réseau |
| Gros envoi sortant (exfiltration possible) | `2000007` | Exfiltration (TA0010) | T1048 Exfiltration par un autre protocole |

**Zeek**

| Détection | Clé | Tactique | Technique |
|---|---|---|---|
| Balayage de ports | `PortScan::Port_Scan_Detected` | Découverte (TA0007) | T1046 Découverte des services réseau |
| Domaines à forte entropie (DGA) | `DNSEntropy::High_Entropy_DNS` | Commande et contrôle (TA0011) | T1568.002 Domaines générés (DGA) |
| Mouvement latéral SMB | `LateralMovement::Lateral_SMB_Access` | Mouvement latéral (TA0008) | T1021.002 Partages SMB d'administration |
| Mouvement latéral RDP | `LateralMovement::Lateral_RDP_Access` | Mouvement latéral (TA0008) | T1021.001 Bureau à distance (RDP) |
| Mouvement latéral DCE/RPC | `LateralMovement::Lateral_DCE_RPC_Access` | Mouvement latéral (TA0008) | T1021.003 DCOM / DCE-RPC |
| Mouvement latéral WinRM | `LateralMovement::Lateral_WinRM_Access` | Mouvement latéral (TA0008) | T1021.006 Administration WinRM |
| Certificat TLS expiré | `SSL::Certificate_Expired` | hygiène, hors ATT&CK | — |
| Certificat TLS proche de l'expiration | `SSL::Certificate_Expires_Soon` | hygiène, hors ATT&CK | — |
| Certificat TLS pas encore valide | `SSL::Certificate_Not_Valid_Yet` | hygiène, hors ATT&CK | — |
| Certificat TLS invalide | `SSL::Invalid_Server_Cert` | hygiène, hors ATT&CK | — |

**beacon-detect**

| Détection | Clé | Tactique | Technique |
|---|---|---|---|
| Communication périodique (balise) | `beaconing` | Commande et contrôle (TA0011) | T1071 Protocole applicatif |
| Connexion anormalement longue | `long_connection` | Commande et contrôle (TA0011) | T1571 Port non standard |
| Tunnel DNS (requêtes encodées) | `dns_tunneling` | Commande et contrôle (TA0011) | T1071.004 Canal sur DNS |

**Yara** (fichiers extraits par Zeek, [yara.md](yara.md) ; une règle tierce sans métadonnées est rattachée par déduction à T1105 *Ingress Tool Transfer*)

| Détection | Clé | Tactique | Technique |
|---|---|---|---|
| Fichier de test antivirus EICAR | `3000001` | contrôle, hors ATT&CK | — |
| Commande PowerShell encodée | `3000002` | Exécution (TA0002) | T1059.001 Commandes PowerShell |
| Document Office à macro automatique | `3000003` | Accès initial (TA0001) | T1566.001 Pièce jointe piégée |
| PDF à contenu actif | `3000004` | Exécution (TA0002) | T1204.002 Ouverture d'un fichier piégé |
| Webshell PHP | `3000005` | Persistance (TA0003) | T1505.003 Webshell |
| Application HTA qui lance des commandes | `3000006` | Contournement des défenses (TA0005) | T1218.005 Exécution par mshta |
| Exécutable à double extension | `3000007` | Contournement des défenses (TA0005) | T1036.007 Double extension de fichier |
| Logiciel de minage | `3000008` | Impact (TA0040) | T1496 Détournement de ressources |
| Script de shell inversé | `3000009` | Exécution (TA0002) | T1059.004 Commandes shell Unix |

**Grafana**

| Détection | Clé | Tactique | Technique |
|---|---|---|---|
| Alerte « Scan de ports » | `ocellane-zeek-portscan` | Découverte (TA0007) | T1046 Découverte des services réseau |
| Alerte « Domaines à forte entropie » | `ocellane-zeek-dga` | Commande et contrôle (TA0011) | T1568.002 Domaines générés (DGA) |
| Alerte « Mouvement latéral » | `ocellane-zeek-lateral` | Mouvement latéral (TA0008) | T1021 Services distants |
| Alerte « Anomalie de volume » | `ocellane-zeek-volume-anomaly` | hygiène, hors ATT&CK | — |
| Alerte « Pic d'alertes Suricata » | `ocellane-suricata-spike` | hygiène, hors ATT&CK | — |
| Alerte « Certificat TLS » | `ocellane-zeek-cert` | hygiène, hors ATT&CK | — |

## Ajouter ou modifier une détection

Le catalogue `DETECTIONS` de `portal/ocellane/attack.py` est la référence. Les tests (`tests/test_configs.py`) vérifient qu'il dit la même chose que :

- les métadonnées des règles maison (`snort/local.rules` : `metadata:mitre_technique T…, mitre_tactic TA…;` ; `suricata/local.rules` : `mitre_tactic_id`, `mitre_tactic_name`, `mitre_technique_id`, `mitre_technique_name`) ;
- les labels des règles Grafana (`grafana/provisioning/alerting/rules.yaml`) ;
- la table `MITRE` de `beacon-detect/beacon_detect.py` ;
- les métadonnées `sid`, `mitre_technique` et `mitre_tactic` des règles Yara maison (`yara/rules/ocellane/ocellane.yar`, test `tests/test_yara.py`) ;
- les notices déclarées par les scripts Zeek.

Pour une nouvelle règle maison : choisir la technique sur attack.mitre.org, l'ajouter à `TECHNIQUES` si elle n'y est pas, ajouter la ligne au catalogue, puis les métadonnées dans la règle (et incrémenter `rev`). Une règle sans équivalent ATT&CK prend `None` : elle apparaît dans les contrôles d'hygiène.

## Lire la matrice

- **Rouge** : des alertes de cette technique sur la plage choisie.
- **Violet** : une détection d'Ocellane est en place, rien vu sur la période. Ce n'est pas un trou.
- **Gris** : technique vue seulement par des règles tierces, sans détection propre.
- Une tactique vide (Exécution, Persistance, Élévation de privilèges, Contournement des défenses, Collecte…) se voit mal depuis le réseau : ces techniques relèvent d'abord d'un agent sur les postes.
