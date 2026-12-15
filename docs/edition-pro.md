# Édition Pro — découpage Community / Pro et extension du portail

Ocellane se distribue en deux éditions (voir `docs/licence.md` pour la licence) :

- **Community** — ce dépôt, AGPL v3, complet pour une sonde utile : moteurs, dashboards, portail
  (flux, ART, santé TCP, SLA, alertes, incidents, audit, rapport exécutif), installation, santé,
  sauvegarde, mise à jour. Jamais bridé, jamais payant.
- **Pro** — abonnement par sonde : assistant IA, rapports PDF planifiables, conformité
  multi-référentiels, intégration ITSM, comptes et rôles, support éditeur.

Le code Pro n'est pas une branche du dépôt Community ni une série de `if licence` : c'est un
**paquet Python séparé, `ocellane_pro`, chargé par le portail au démarrage s'il est présent**.
Le portail Community ne le connaît que par un contrat d'extension stable (ci-dessous). Sans le
paquet, le portail est l'édition Community, sans erreur ni menu fantôme.

## 1. Où vit le code

| Phase | Emplacement du paquet | Pourquoi |
|---|---|---|
| Jusqu'à la version 2.2.0 | `pro/ocellane_pro/` dans ce dépôt | mise au point du contrat d'extension, exercé par la CI à chaque commit |
| **Depuis le split** | dépôt privé `ocellane-pro` (`git subtree split --prefix=pro`) | le code Pro publié jusque-là reste sous AGPL (il l'est déjà) ; la valeur de l'édition Pro est dans les évolutions, le support et la licence, pas dans la rétroactivité |

Ce dépôt ne contient plus de code Pro : `pro/` est ignoré par git (`.gitignore`) et
`test_no_pro_code_tracked_in_this_repo` échoue si un fichier y est suivi. Sur un poste de
développement, le dépôt privé est cloné dans `pro/` à la racine de ce dépôt ; ailleurs, il est
désigné par `OCELLANE_PRO_PATH` (§ 5). Le `README.md` du dépôt privé décrit le paquet lui-même.

## 2. Recherche du paquet au démarrage (`portal/ocellane/extensions.py`)

Dans l'ordre :

1. `OCELLANE_PRO=off` dans `.env` → jamais chargé (tests, démonstration Community).
2. `OCELLANE_PRO_PATH=/opt/ocellane-pro` → le dossier est ajouté à `sys.path` ; c'est la forme
   de déploiement chez un client (copie du dépôt privé ou archive livrée avec la licence).
3. `pro/` à la racine du dépôt → clone du dépôt privé sur un poste de développement (ignoré par git).
4. Paquet installé dans l'environnement du portail (`pip install …/ocellane-pro`).

Trouvé → `ocellane_pro.register(api)` est appelé. Une exception dans `register()` est journalisée
et le portail **continue en Community** : rien de ce que l'extension a déclaré à moitié n'est
conservé. L'état est visible sur la page *Statut* (carte *Édition et licence*, ligne « Extension
Pro ») et dans `make license-status`.

## 3. Contrat d'extension (`ExtensionAPI`)

L'extension s'exécute dans le processus du portail, avec `portal/` sur `sys.path` : elle peut
importer `config` et `ocellane.*` (client Elasticsearch, licence, hostgroups…). Le portail lui
fournit :

| Méthode | Rôle |
|---|---|
| `api.describe(nom, version, fonctions)` | identité du paquet et clés de `ocellane.license.PRO_FEATURES` qu'il fournit |
| `api.register_blueprint(bp)` | routes et templates (préfixe de template `pro/` obligatoire pour ne jamais masquer ceux du portail) |
| `api.add_nav(section, label, endpoint, icône, i18n=, admin_only=, blank=)` | entrée de menu latéral ; sections `obs`, `sec`, `report`, `infra` |
| `api.add_command(label, url, icône, hint=, key=)` | entrée de la palette de commandes (Ctrl+K) |
| `api.add_partial(slot, template)` | fragment inséré dans une page Community (slot `status` : cartes de la page *Statut* ; slot `report` : sections du rapport exécutif) |
| `api.add_status_provider(nom, fn)` | donnée calculée pour la page *Statut*, exposée en `ext.<nom>` aux fragments ; une erreur ne masque pas les autres cartes |
| `api.add_background_task(nom, fn, secondes)` | tâche périodique exécutée dans un thread du portail (une erreur est journalisée, la tâche continue) |
| `api.provide(nom, valeur)` | variable de template globale (ex. `ai_enabled`, lue par les boutons ✨ des pages Community ; `evidence_pack_enabled`, lue par la fenêtre *Preuves*) |
| `api.set_brand_provider(fn)` | marque affichée (`brand` dans les templates : nom, accroche, logo, couleur, contact, pied de page) ; `fn()` retourne un dict partiel ou None. Sans fournisseur, la marque est celle du produit. La mention du logiciel et le lien vers son code source restent affichés |
| `api.login_required`, `api.admin_required`, `api.pro_required(fonction)` | les décorateurs du portail — `pro_required` répond 402 sans licence quand `LICENSE_ENFORCE=true` |
| `api.config`, `api.app` | configuration du portail et application Flask |

Les URL des fonctions Pro sont stables (`/api/explain`, `/api/summary`,
`/api/pcap-analysis/explain`, `/reports`, `/api/reports/generate`, `/compliance`, `/api/evidence/pack`) : les templates
Community les appellent directement et n'ont pas à savoir qui les sert.

## 4. Ce que fournit `ocellane_pro` (0.21.0)

| Fonction (`PRO_FEATURES`) | Module | Contenu |
|---|---|---|
| `ia` | `ia.py`, `llm_client.py`, `llmops.py` | explication d'alertes, résumé exécutif, narration PCAP (Ollama, 100 % on-prem), carte LLMOps de la page Statut, variable `ai_enabled` |
| `reports` | `reports.py`, `templates/pro/reports.html`, `scripts/generate-report-pdf.py` | historique, génération à la demande ou planifiée (n8n, cron), téléchargement |
| `compliance` | `compliance.py`, `templates/pro/compliance.html` | NIST CSF 2.0, ANSSI, ISO 27001 ; NIS2 reste dans `ocellane/referentials.py` (Community, utilisé par le rapport exécutif) |
| `rbac` | `rbac.py`, `templates/pro/admin_users.html` | magasin de comptes nominatifs (`portal/data/users.json`, scrypt), rôles lecture / opérateur / administrateur, page *Comptes et rôles* |
| `evidence` | `evidence_pack.py`, `templates/pro/evidence.html`, `evidence_summary.html` | dossier de preuves d'une alerte ou d'un incident : archive avec résumé PDF, journaux bruts, PCAP, empreintes SHA-256 signées par la sonde ; ticket avec le dossier en pièce jointe (`docs/dossier-preuves.md`) |
| `inventory` | `inventory_pro.py`, `templates/pro/inventory_registry.html`, `inventory_report.html` | registre durable des équipements, alerte sur un équipement inconnu (portail, webhook, ticket à la demande ou automatique), journal des changements, rapport d'inventaire imprimable ou PDF (`docs/registre-equipements.md`) |
| `fleet` | `fleet.py`, `provision.py`, `pro/firstboot/`, `templates/pro/fleet.html`, `fleet_probe.html`, `_status_fleet.html` | parc de sondes : une console reçoit le résumé (compteurs seulement) que chaque sonde appairée lui pousse en HTTPS sortant ; appairage par code à usage unique, jeton par sonde, nombre de sondes borné par la licence ; regroupement par client, fiche d'une sonde avec 7 jours d'historique, alerte sur une sonde muette, console seule en conteneurs (`pro/console/`) (`docs/console-multi-sondes.md`) ; lot de sondes préconfigurées : fichier de réponses par sonde, installation sans assistant et rattachement au premier démarrage (`docs/lot-de-sondes.md`) |
| `mcp_actions` | `mcp_actions.py`, `templates/pro/mcp_actions.html` | actions MCP : un assistant IA dépose une demande (dossier de preuves, brouillon de ticket, décision sur un équipement du registre, rapport PDF ; au niveau 2, blocage ou déblocage d'une adresse publique par AutoBlock et automatisme pris dans la liste de l'administrateur, validés par un administrateur avec son mot de passe), une personne la valide sur la page *Actions demandées*, le portail l'exécute ; quatre verrous fermés par défaut, point d'accès et jeton séparés de la lecture, journal chaîné (`docs/mcp-actions.md`) |
| `chains` | `attack_chains.py`, `templates/pro/chains.html`, `chain.html` | chaînes d'attaque par hôte : alertes d'un hôte interne sur 24 h à 7 j rangées en cinq étapes (reconnaissance, accès, contrôle, mouvement latéral, exfiltration) à partir des tactiques MITRE ATT&CK, score de 0 à 100, campagnes (adresse externe commune), dossier de preuves de la chaîne, lien depuis la page *Incidents* (`attack_chains_enabled`, `chain_hosts`) ; analyse de fond qui annonce chaque progression (journal, webhook, ticket automatique), section du rapport exécutif, outil MCP de lecture `attack_chains` (`docs/chaines-attaque.md`) |
| `siem` | `siem_export.py`, `templates/pro/siem.html`, `_status_siem.html` | export des alertes vers un SIEM : syslog RFC 5424 sur TLS, TCP ou UDP, message CEF ou JSON (ECS), curseur qui n'avance qu'après un envoi réussi, message de test, ligne de la page Statut (`docs/export-siem.md`) |
| `vulns` | `vuln_exposure.py`, `templates/pro/vulns.html`, `_status_vulns.html` | exposition réelle aux exploits : pour chaque alerte dont la règle cite une CVE (`ocellane.cve`, Community) et qui vise un équipement interne, verdict « exposé », « version corrigée » ou « à vérifier » à partir des versions vues par l'inventaire passif ; catalogue local CVE et liste KEV (`portal/data/cve/catalog.json`) importé depuis des fichiers ou mis à jour en ligne sur demande, ligne de la page Statut (`docs/exposition-cve.md`) |
| `msp` | `msp.py`, `brand.py`, `templates/pro/msp_customers.html`, `brand.html`, `client_base.html`, `client_denied.html`, `_brand_header.html`, `_brand_footer.html` | mode prestataire : fiches clients du parc (reprise des anciens libellés), comptes limités à leurs clients (techniciens, comptes clients en lecture seule), refus par défaut de toute page hors du parc, `/auth/check` refusé, espace client sans menu du portail ; marque blanche (nom, logo, couleur, contact) sur le portail, la connexion et les PDF, diffusée de la console aux sondes (`docs/mode-prestataire.md`) |
| `itsm` | `scripts/itsm-sync.py`, `n8n-servicenow.json`, `n8n-jira.json` | synchronisation des tickets vers ServiceNow / Jira, pièces jointes comprises (`docs/itsm-setup.md`) |

Côté Community, ce qui est partagé par les deux éditions et reste dans `portal/` :

- **Authentification** (`ocellane/users.py`) : compte d'amorçage `PORTAL_USERNAME` /
  `PORTAL_PASSWORD` (administrateur), rôles, garde-fou « rôle lecture » (`before_request`),
  journal `portal/data/auth.log`, `/auth/check` pour Caddy / Grafana. L'extension y enregistre son
  magasin de comptes (`api.set_user_store`) : les comptes stockés sont interrogés en premier, le
  compte d'amorçage reste un secours. Sans extension : un seul compte, administrateur.
- **Tickets locaux et automatisations** (`scripts/automation/`) : `create-ticket.py` (tickets YAML
  dans `tickets/drafts/`, utilisé par `npm-alerts.py`, `iface-saturation.py`, `escalade.py`),
  `weekly-report.py`, `daily-npm-report.py` et leurs workflows n8n. Seule la **poussée vers un
  ITSM** est Pro.
- **Support** (`support`) : pas de code, c'est le contrat.

## 5. Déploiement chez un client

```bash
# sur la sonde, à côté du dépôt Community installé par install.sh
sudo git clone git@github.com:Ourslow/ocellane-pro.git /opt/ocellane-pro   # ou l'archive livrée
echo "OCELLANE_PRO_PATH=/opt/ocellane-pro" | sudo tee -a /chemin/ocellane/.env
sudo systemctl restart ocellane-portal
make license-status      # « Extension Pro : ocellane-pro x.y.z … »
```

Puis coller la licence dans la page *Licence* du portail. `scripts/upgrade.sh` ne touche pas à
`/opt/ocellane-pro` : la mise à jour de l'extension est un `git pull` (ou une nouvelle archive)
dans ce dossier, documentée avec chaque version Pro. Les versions se suivent : une version Pro
déclare la version minimale du portail Community qu'elle requiert (à ajouter dans
`register()` avant la première livraison).

## 6. Procédure de split (faite)

1. `git subtree split --prefix=pro -b pro-export` puis push de cette branche dans le dépôt privé
   `ocellane-pro` (historique conservé).
2. Dans ce dépôt : `git rm -r pro/` et `pro/` ajouté au `.gitignore` ; les tests de l'extension
   réelle deviennent des tests d'absence (Community pure, `test_extensions.py`) ;
   `test_pro_rbac.py`, les tests des routes IA et le bridage 402 sur les routes Pro partent avec
   le paquet (`pro_required` reste testé ici, sur une vue factice) ; `pytest.ini` / `make lint` /
   la CI retirent `pro` de leurs chemins.
3. CI du dépôt privé : les tests de l'extension, lancés contre un checkout du dépôt Community à la
   version minimale supportée.
4. `docs/licence.md`, le README et ce document décrivent le déploiement du § 5.

## 7. Tests

Ce dépôt :

- `portal/tests/test_extensions.py` : chargeur (désactivé, absent, paquet factice, paquet cassé),
  Community pure (aucun fichier suivi dans `pro/`, routes et menu Pro absents, carte de statut),
  `test_community_auth_without_user_store` : compte d'amorçage seul.
- `portal/tests/test_license.py` : `pro_required` répond 402 quand `LICENSE_ENFORCE=true` et que
  la licence ne couvre pas la fonction.
- `portal/tests/test_csp.py` : si un clone du dépôt privé est présent dans `pro/`, ses templates
  suivent les mêmes règles CSP (nonce, pas de gestionnaire inline).
- Les tests du portail forcent `OCELLANE_PRO=off` (`conftest.py`) : ils testent l'édition
  Community même quand le dépôt privé est cloné dans `pro/`.

Dépôt privé : magasin de comptes (création, rôles, garde-fous, journal), routes IA, rapports,
conformité, bridage 402 sur les routes réelles, `ruff`.
