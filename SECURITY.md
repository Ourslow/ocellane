# Politique de sécurité

Ocellane est une sonde réseau : elle voit du trafic sensible et peut, si on l'active, bloquer des adresses. Les failles sont traitées en priorité.

## Signaler une vulnérabilité

**N'ouvrez pas d'issue publique.** Utilisez le signalement privé de GitHub :
[Security → Report a vulnerability](https://github.com/Ourslow/ocellane/security/advisories/new).

Indiquez si possible :

- la version (`make version` ou fichier `VERSION`) et le mode de déploiement (une VM, deux VM, profil `proxy`) ;
- le composant concerné (portail, AutoBlock, scripts, configuration d'un moteur, image Docker…) ;
- les étapes pour reproduire, l'impact constaté et, si vous en avez une, une piste de correction.

N'envoyez ni capture réseau réelle ni donnée personnelle : un PCAP synthétique ou anonymisé suffit.

## Ce qui se passe ensuite

| Étape | Délai visé |
|---|---|
| Accusé de réception | 3 jours ouvrés |
| Première évaluation (gravité, versions touchées) | 10 jours ouvrés |
| Correctif publié pour une faille critique ou haute | 30 jours |

Le projet est maintenu par une seule personne : ces délais sont des objectifs, pas un engagement contractuel (le support contractuel relève de l'édition Pro). Vous êtes tenu informé à chaque étape. Une fois le correctif publié, un avis de sécurité GitHub décrit la faille et vous crédite si vous le souhaitez.

## Versions maintenues

Seule la dernière version mineure publiée reçoit des correctifs de sécurité. Mettez à jour avec `make upgrade`.

## Périmètre

Dans le périmètre : le code de ce dépôt (portail, scripts, configurations, Dockerfile, workflows) et les images `ghcr.io/ourslow/ocellane/*`.

Hors périmètre : les failles propres aux briques tierces (Zeek, Snort, Suricata, Elasticsearch, Grafana, Kibana, Arkime, ntopng, NetBox, CrowdSec, n8n, Caddy, Ollama), à signaler à leurs projets ; sauf si c'est la configuration livrée par Ocellane qui les expose.

## Bonnes pratiques de déploiement

- Exposer le portail uniquement derrière le profil `proxy` (HTTPS, authentification unifiée), jamais les ports bruts sur Internet.
- Garder les secrets générés par `install.sh` ; ne jamais réutiliser les valeurs d'exemple de `.env.example`.
- Réserver l'interface de capture au trafic miroir, sans adresse IP.
- Activer AutoBlock seulement après une période d'observation.
