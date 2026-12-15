# Serveur MCP — accès des modèles d'IA aux données de la sonde

Ocellane embarque un serveur [MCP](https://modelcontextprotocol.io) (Model Context Protocol) qui
permet à un modèle d'IA (Claude, un modèle local via Ollama, un workflow n8n…) d'interroger la sonde :
« qu'est-ce qui a changé sur le réseau depuis ce matin ? », « que sait-on de 10.0.0.42 ? »,
« l'appli métier est-elle lente à cause du réseau ou du serveur ? ».

- **Lecture seule** : aucun outil ne modifie Elasticsearch, la sonde ou le réseau.
- **Agrégats, jamais de logs bruts** : chaque réponse commence par une phrase chiffrée (`summary`)
  et tient sous 4 Ko (≈ 1 000 tokens), quelle que soit la taille des index.
- **Édition Community** : le serveur et ses outils font partie du dépôt AGPL, sans licence.

## Démarrage

`./install.sh` génère `MCP_TOKEN` dans `.env` et installe le service systemd `ocellane-mcp`
(127.0.0.1:5060). Sans systemd (WSL) : `make mcp` / `make mcp-stop`.

| Commande | Rôle |
|---|---|
| `make mcp-token` | affiche le jeton à donner aux clients |
| `make mcp-log` | suit le journal des appels (`portal/data/mcp.log` : outil, paramètres, taille, durée) |
| `make health` | contrôle « Serveur MCP » (optionnel : avertissement s'il est arrêté) |

## Transports

| Mode | Adresse | Authentification | Usage |
|---|---|---|---|
| HTTP (service) | `https://<sonde>/mcp` via Caddy (profil `proxy`), `http://127.0.0.1:5060/mcp` en local | `Authorization: Bearer <MCP_TOKEN>` | clients distants, n8n |
| stdio | `portal/.venv/bin/python3 portal/mcp_server.py --stdio` | celle de la session (SSH) | client sur la sonde ou via SSH |

Le serveur n'écoute que sur 127.0.0.1 ; Caddy est le seul point d'entrée réseau. La route `/mcp` ne
passe pas par la session du portail (un client d'IA n'a pas de navigateur) : c'est le serveur qui
vérifie le jeton. Il refuse de démarrer en HTTP sans `MCP_TOKEN` d'au moins 32 caractères.

## Brancher un client

**Claude Code** (poste de l'analyste) :

```bash
claude mcp add --transport http ocellane https://sonde.exemple.fr/mcp \
  --header "Authorization: Bearer $(ssh ocellane@sonde 'cd ocellane && make -s mcp-token')"
```

Avec la CA locale de Caddy (`OCELLANE_TLS=internal`), exporter le certificat (`make proxy-ca`) et
l'ajouter au magasin de confiance du poste (ou `NODE_EXTRA_CA_CERTS=ocellane-ca.crt`).

**Claude Desktop ou tout client stdio**, via SSH, sans jeton :

```json
{
  "mcpServers": {
    "ocellane": {
      "command": "ssh",
      "args": ["ocellane@sonde", "/home/ocellane/ocellane/portal/.venv/bin/python3",
               "/home/ocellane/ocellane/portal/mcp_server.py", "--stdio"]
    }
  }
}
```

**n8n** : nœud *MCP Client Tool*, transport HTTP streamable, URL `https://<sonde>/mcp`, en-tête
`Authorization: Bearer <MCP_TOKEN>`.

**Assistant du portail (Ollama, 100 % sur la sonde)** : prévu dans l'édition Pro, le portail jouera
le rôle de client MCP et passera ces outils au modèle local.

## Outils

| Outil | Question | Paramètres |
|---|---|---|
| `network_overview` | Comment va le réseau ? Volume et tendance, top émetteurs / destinations / ports, alertes par sévérité | `hours` |
| `top_talkers` | Qui échange le plus d'octets, éventuellement dans un groupe d'hôtes ? | `hours`, `limit`, `hostgroup` |
| `search_alerts` | Alertes Suricata + Snort regroupées par signature (nombre, moteurs, 1re / dernière vue, couples d'IP) | `hours`, `severity`, `engine`, `query`, `limit` |
| `alert_timeline` | Y a-t-il un pic d'alertes, et quand ? | `hours` |
| `investigate_ip` | Fiche d'une IP : alertes, activité Zeek, groupes d'hôtes, contexte NetBox | `ip` |
| `correlate_flow` | Ce que Zeek, Suricata et Snort disent d'un même flux (Community ID) | `community_id` |
| `dns_activity` | Top domaines, NXDOMAIN, clients en échec, domaines à forte entropie (DGA, seuil 3,5) | `hours`, `domain`, `limit` |
| `tls_certificates` | Certificats expirés, bientôt expirés ou auto-signés | `expiring_days`, `limit` |
| `app_performance` | Temps de réponse HTTP / DNS / TLS (p50 / p95 / p99) et santé TCP | `ip`, `hours` |
| `sla_status` | Respect des SLA, heures ouvrées et non ouvrées | `days` |
| `list_incidents` | Incidents (rafales d'alertes), sévérité, IP, kill chain | `hours`, `limit` |
| `sonde_health` | État des services de la sonde | — |
| `attack_coverage` | Couverture MITRE ATT&CK : techniques détectées et alertes observées par tactique | `hours` |

Bornes communes : fenêtre de 168 h (7 jours) au plus, listes de 50 éléments au plus. Une liste
raccourcie pour tenir dans la limite de taille est signalée par `truncated: true`.

**Ressources** : `ocellane://schema` (index, champs et conventions : le modèle sait ce qu'il lit),
`ocellane://hostgroups`, `ocellane://thresholds`.

## Données personnelles

Les réponses contiennent des IP internes, des domaines visités, des noms d'hôtes. Avant de brancher un
modèle hébergé hors de l'entreprise :

- `MCP_REDACT=internal` remplace les IP privées par `int-xxxxxx` et les noms d'hôtes par
  `hote-xxxxxx`. Les alias sont stables (HMAC du jeton) et acceptés en entrée : le modèle peut
  demander `investigate_ip("int-3fa2c1")`, le serveur retrouve l'adresse réelle.
- Les IP publiques et les domaines restent en clair : ce sont eux qui servent à l'analyse.
- Le journal `portal/data/mcp.log` trace chaque appel, pour l'audit.

Avec un modèle local (Ollama), aucune donnée ne quitte la sonde et la pseudonymisation est inutile.

## Réglages (`.env`)

| Variable | Défaut | Rôle |
|---|---|---|
| `MCP_TOKEN` | généré | jeton Bearer exigé en HTTP |
| `MCP_REDACT` | `off` | `internal` pour pseudonymiser |
| `MCP_PORT` | `5060` | port local du service |
| `MCP_MAX_BYTES` | `4096` | taille maximale d'une réponse d'outil |
| `MCP_RATE_LIMIT` | `120` | appels d'outils par minute (0 = sans limite) |
| `OCELLANE_UPSTREAM_MCP` | `localhost:5060` | où Caddy joint le serveur |

## Code

- `portal/ocellane/mcp_tools.py` : les outils et les garde-fous (compaction, pseudonymisation, limite
  de débit, journal), sans dépendance au SDK MCP.
- `portal/mcp_server.py` : exposition stdio / HTTP avec le SDK Python officiel (`mcp`), contrôle du jeton.
- `portal/tests/test_mcp.py` : outils sur Elasticsearch simulé, transport HTTP et jeton.

Ajouter un outil : une fonction décorée `@guarded` dans `mcp_tools.py`, ajoutée à `TOOLS`, avec une
docstring qui dit au modèle à quelle question elle répond. Les outils qui agissent relèvent de
l'édition Pro : ils ne font que déposer une demande, qu'une personne valide dans le portail, et sont
servis sur un point d'accès à part avec son propre jeton ([Actions MCP](mcp-actions.md)). Le point
d'accès `/mcp` reste en lecture seule.
