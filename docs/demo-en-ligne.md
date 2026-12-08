# Démonstration en lecture seule

Une instance du portail que n'importe qui peut ouvrir sans compte, pour voir Ocellane avant de l'installer. Elle ne contient **que des données fictives**, produites par les simulateurs du dépôt.

## Ce qu'elle contient

Trois conteneurs (`scripts/demo/docker-compose.demo.yml`) :

| Service | Rôle |
|---|---|
| `elasticsearch` | stocke les données fictives (1 Go de mémoire) |
| `portal` | le portail, en mode démonstration (`OCELLANE_DEMO=true`) |
| `seed` | remplit Elasticsearch au démarrage, puis rafraîchit les données toutes les 6 heures et supprime ce qui a plus de 8 jours |

Pas de moteur de capture, pas d'interface réseau en écoute, pas d'IA, pas de Grafana : seulement le portail et ses pages.

## Ce que change le mode démonstration

- **Aucune connexion** : chaque visiteur est le compte `demo`, en lecture seule. Le formulaire de connexion est désactivé.
- **Aucune action** : toute requête qui modifie quelque chose est refusée (seuils, hostgroups, rapports, licence, machines virtuelles, explication par l'IA).
- **Bandeau** en haut de chaque page : « Démonstration : toutes les données sont fictives ».
- Les analyses qui lancent un script (graphe et scores IOC, topologie, flux applicatifs, VoIP, PCAP) s'exécutent une seule à la fois et leur réponse est gardée 10 minutes.

Ce mode ne s'active jamais tout seul. **Ne le réglez jamais sur une sonde qui voit du vrai trafic** : il ouvrirait vos données à tous.

## La lancer sur votre poste

```bash
make demo-up        # construit l'image, démarre, remplit les données (2 à 3 minutes)
# → http://localhost:5050
make demo-down      # arrête la démonstration et efface ses données
```

Il faut Docker, 3 Go de mémoire libres et 2 Go de disque. Par défaut, la démonstration n'écoute que sur `127.0.0.1`.

## La mettre en ligne

1. Une petite machine suffit : 2 vCPU, 4 Go de mémoire, 20 Go de disque.
2. Clonez le **dépôt public**, pas une copie de travail : l'image ne doit rien contenir de local. La liste `scripts/demo/Dockerfile.dockerignore` écarte par sécurité les fichiers `.env`, les données du portail, les captures et les caches d'analyse.
3. Placez un reverse proxy HTTPS devant (Caddy, par exemple) et laissez la démonstration sur `127.0.0.1` :
   ```bash
   export DEMO_SECRET_KEY="$(openssl rand -hex 32)"
   docker compose -f scripts/demo/docker-compose.demo.yml up -d --build
   ```
   ```
   demo.exemple.fr {
       reverse_proxy 127.0.0.1:5050
   }
   ```
4. Mettez l'image à jour à chaque version : `git pull`, puis la même commande.

Réglages possibles (variables d'environnement) : `DEMO_BIND` (adresse d'écoute, `127.0.0.1` par défaut), `DEMO_REFRESH_HOURS` (6), `DEMO_KEEP_DAYS` (8).

## Limites

- Les données viennent d'un simulateur : les volumes et les scores sont plausibles, pas réalistes. Un poste peut y paraître plus exposé qu'il ne le serait.
- La capture complète des paquets n'est pas active : la fenêtre « Preuves » montre les flux et les journaux, pas de PCAP.
- Les pages qui dépendent d'un service absent (Grafana, sondes actives, NetBox, IA) s'affichent sans leurs données.
