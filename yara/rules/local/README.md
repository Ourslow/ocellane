# Règles Yara locales

Déposez ici vos propres règles (`*.yar` ou `*.yara`) : le service `yara-scan` les charge
sans redémarrage, avec les règles maison (`../ocellane/`) et les règles tierces de
`make yara-update` (`../vendor/`). Ce répertoire n'est pas suivi par git : une mise à
jour d'Ocellane ne touche pas à vos règles.

Métadonnées reconnues (`meta:`), toutes facultatives :

| Clé | Rôle |
|---|---|
| `description` | texte de l'alerte |
| `severity` | 1 haute (par défaut), 2 moyenne, 3 basse |
| `mitre_technique`, `mitre_tactic` | rattachement ATT&CK (ex. `T1105`, `Command and Control`) |
| `sid` | identifiant de l'alerte ; à éviter dans 3000001-3000999 (règles maison) |
| `category` | catégorie affichée |

Variables externes disponibles dans les conditions : `filename`, `mime_type`, `source`
(`HTTP`, `SMB`, `FTP`, `SMTP`…). Voir `docs/yara.md`.
