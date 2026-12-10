# ITSM Setup — ServiceNow + JIRA via n8n

Guide de configuration de l'intégration ITSM de Ocellane (**édition Pro**, voir `edition-pro.md`).  
Script : `scripts/itsm-sync.py` de l'extension Pro (`/opt/ocellane-pro` chez un client)  
Workflows n8n : `scripts/n8n-servicenow.json` / `n8n-jira.json` du même dossier

---

## ServiceNow

### 1. Créer un utilisateur API

1. Aller dans **User Management > Users** (`/now/nav/ui/classic/params/target/sys_user_list.do`)
2. Créer un nouvel utilisateur : `ocellane-api`
3. Cocher **Web service access only**
4. Définir un mot de passe fort
5. Attribuer le rôle `itil` (onglet **Roles** → Add role → `itil`)

> Le rôle `itil` donne accès en lecture/écriture aux incidents (`incident` table).

### 2. Tester avec curl

```bash
SNOW_INSTANCE=mycompany
SNOW_USER=ocellane-api
SNOW_PASSWORD=votre_motdepasse

# Créer un incident de test
curl -s -u "${SNOW_USER}:${SNOW_PASSWORD}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -X POST \
  "https://${SNOW_INSTANCE}.service-now.com/api/now/table/incident" \
  -d '{
    "short_description": "Test Ocellane ITSM",
    "urgency": "3",
    "category": "network",
    "description": "Test de connexion depuis itsm-sync.py"
  }' | python3 -m json.tool | grep '"number"'
```

Réponse attendue : `"number": "INC0012345"`

### 3. Configurer les variables d'environnement

Dans `.env` (copié depuis `.env.example`) :

```env
ITSM_BACKEND=servicenow
SNOW_INSTANCE=mycompany
SNOW_USER=ocellane-api
SNOW_PASSWORD=votre_motdepasse
```

### 4. Mapping des champs

| Ocellane YAML | ServiceNow       | Notes                          |
|---------------|------------------|--------------------------------|
| `title`       | `short_description` |                             |
| `priority: critical` | `urgency: 1` | Haute priorité              |
| `priority: high`     | `urgency: 2` |                             |
| `priority: medium`   | `urgency: 3` | Défaut                      |
| `priority: low`      | `urgency: 4` |                             |
| `category`    | `category`       |                                |
| Lignes `acceptance:` | `description` | Concaténées              |

---

## JIRA

### 1. Créer un API token Atlassian

1. Aller sur https://id.atlassian.com/manage-profile/security/api-tokens
2. Cliquer **Create API token**
3. Nom : `ocellane-itsm`
4. Copier le token généré (affiché une seule fois)

> Le token est lié au compte utilisateur : utiliser un compte de service dédié en production.

### 2. Tester avec curl

```bash
JIRA_URL=https://mycompany.atlassian.net
JIRA_USER=user@company.com
JIRA_TOKEN=votre_token
JIRA_PROJECT_KEY=NOC

# Créer une issue de test
curl -s -u "${JIRA_USER}:${JIRA_TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -X POST \
  "${JIRA_URL}/rest/api/3/issue" \
  -d '{
    "fields": {
      "project": {"key": "'"${JIRA_PROJECT_KEY}"'"},
      "summary": "Test Ocellane ITSM",
      "issuetype": {"name": "Bug"},
      "priority": {"name": "Medium"},
      "labels": ["network", "ocellane"],
      "description": {
        "type": "doc",
        "version": 1,
        "content": [{"type": "paragraph", "content": [{"type": "text", "text": "Test de connexion depuis itsm-sync.py"}]}]
      }
    }
  }' | python3 -m json.tool | grep '"key"'
```

Réponse attendue : `"key": "NOC-42"`

### 3. Configurer les variables d'environnement

Dans `.env` :

```env
ITSM_BACKEND=jira
JIRA_URL=https://mycompany.atlassian.net
JIRA_USER=user@company.com
JIRA_TOKEN=votre_token
JIRA_PROJECT_KEY=NOC
```

### 4. Mapping des champs

| Ocellane YAML | JIRA              | Notes                        |
|---------------|-------------------|------------------------------|
| `title`       | `summary`         |                              |
| `priority: critical` | `priority: Critical` |                    |
| `priority: high`     | `priority: High`     |                    |
| `priority: medium`   | `priority: Medium`   | Défaut               |
| `priority: low`      | `priority: Low`      |                    |
| `category`    | `labels[0]`       | `["category", "ocellane"]`   |
| Lignes `acceptance:` | `description` | Format ADF (doc v1)      |

---

## n8n

### 1. Pré-requis

- n8n démarré via `docker compose up -d` (service `ocellane-n8n`)
- Accès : http://localhost:5678
- Variable d'environnement `TEAMS_WEBHOOK_URL` configurée dans n8n (Settings > Variables)

### 2. Importer le workflow ServiceNow

1. Dans n8n : **Workflows > Import from file**
2. Sélectionner `/opt/ocellane-pro/scripts/n8n-servicenow.json`
3. Activer le workflow (bouton toggle en haut à droite)

Le workflow :
- Se déclenche toutes les **10 minutes** (Schedule Trigger)
- Exécute `itsm-sync.py --backend servicenow --verbose`
- Parse stdout avec un nœud Code JS : extrait les numéros `INC\d+`
- Si au moins 1 incident créé → envoie une Teams Adaptive Card

### 3. Importer le workflow JIRA

1. **Workflows > Import from file**
2. Sélectionner `/opt/ocellane-pro/scripts/n8n-jira.json`
3. Activer le workflow

Le workflow :
- Même structure que ServiceNow mais avec `--backend jira`
- Regex : `\b([A-Z][A-Z0-9]+-\d+)\b` pour capturer les clés JIRA (ex: `NOC-42`)
- Teams card : "X issue(s) créée(s) dans JIRA [NOC]"

### 4. Vérifier l'exécution

Dans n8n : **Executions** — chaque run affiche stdout, le résultat du parsing et le statut du POST Teams.

### 5. Mode dry-run pour tester

```bash
# Tester sans créer de tickets ITSM
python3 /opt/ocellane-pro/scripts/itsm-sync.py \
  --backend servicenow --dry-run --verbose

# Lister les tickets en attente (aucune action ITSM)
python3 /opt/ocellane-pro/scripts/itsm-sync.py \
  --backend none --verbose
```

---

## Pièces jointes : dossier de preuves

Un ticket créé depuis le portail avec **Créer un ticket** (voir [dossier-preuves.md](dossier-preuves.md))
porte un champ `attachment`. Après la création du ticket, la synchronisation envoie l'archive :

| Backend | Appel | Droit nécessaire |
|---|---|---|
| ServiceNow | `POST /api/now/attachment/file?table_name=incident&table_sys_id=…` | rôle `itil` (écriture sur l'incident) |
| JIRA | `POST /rest/api/3/issue/<clé>/attachments` (en-tête `X-Atlassian-Token: no-check`) | permission *Create attachments* sur le projet |

Seuls les fichiers du dossier `evidence/` sont envoyés, et seulement si leur empreinte SHA-256 est
celle du ticket (`attachment_sha256`). Le ticket reçoit `attachment_sent` une fois l'archive
envoyée ; en cas d'échec, l'envoi est retenté au passage suivant sans recréer le ticket. Les
plafonds de taille sont ceux de l'ITSM (pièces jointes ServiceNow : `com.glide.attachment.max_size` ;
Jira Cloud : réglage *Attachment size* de l'administration).

---

## Note sécurité

- Les credentials (`SNOW_PASSWORD`, `JIRA_TOKEN`) ne sont **jamais loggés en clair**
- En mode `--verbose`, le champ `auth` est masqué : `user:***`
- Ne jamais commiter `.env` sur git (déjà dans `.gitignore`)
- Utiliser un compte de service dédié avec droits minimaux (rôle `itil` pour ServiceNow, accès projet uniquement pour JIRA)
