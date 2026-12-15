# Mode prestataire : clients et espaces clients (édition Pro)

Un prestataire qui suit plusieurs clients depuis une [console multi-sondes](console-multi-sondes.md)
peut ouvrir à chaque client un accès en lecture seule qui ne montre que ses sondes, et limiter
les techniciens de son équipe aux clients qu'ils suivent. Clé de licence : `msp` (avec `fleet`).

## Fiches clients

Chaque sonde du parc est rattachée à une fiche client : identifiant stable (`c` suivi de
8 caractères), nom, contact et notes. Page **Clients** de la console (administrateur).

- Ajouter une sonde avec un nom de client nouveau crée la fiche ; un nom existant, même écrit avec
  une autre casse ou d'autres espaces, rattache la sonde à la fiche existante.
- Renommer un client renomme toutes ses sondes ; leur jeton et leur historique ne bougent pas.
- Un client ne se retire que s'il n'a plus de sonde active ni de compte rattaché.
- À la mise à jour, les libellés des sondes déjà appairées deviennent des fiches automatiquement,
  à la première lecture du parc.

Fichier : `portal/data/fleet/customers.json`, sauvegardé avec le reste de `portal/data`.

## Comptes limités

| Compte | Rôle | Clients visibles | Ce qu'il voit et fait |
|---|---|---|---|
| Administrateur | Administrateur | Tous | Tout, dont les fiches clients et les comptes |
| Technicien | Opérateur ou Lecture | Tous, ou une liste | Le parc et les fiches des sondes de ses clients |
| Compte client | Lecture, imposé | Un seul | Son espace : ses sondes, leur historique sur 7 jours, leurs événements |

- Un **compte client** se crée depuis la page **Clients** (ligne du client, « Compte »). Il est
  toujours en lecture seule et rattaché à un seul client ; pour un autre client, créez un autre
  compte.
- Un **technicien** se limite depuis la page **Comptes et rôles**, colonne « Clients visibles » :
  aucun client choisi veut dire tous les clients. Un administrateur n'est jamais limité.

## Cloisonnement

Un compte limité (client ou technicien) n'a accès qu'à :

- `/fleet` et `/api/fleet` : le parc, réduit à ses clients ;
- `/fleet/<sonde>` et `/api/fleet/<sonde>/history` : la fiche d'une de leurs sondes ;
- la connexion et la déconnexion.

Tout le reste répond **403**, y compris les pages ajoutées plus tard : le contrôle est une liste
de pages autorisées, pas une liste de pages interdites. Une sonde d'un autre client répond comme
une sonde inconnue (404 sur l'API). `/auth/check` refuse aussi ces comptes : pas d'accès à Grafana,
Kibana ni aux autres outils derrière Caddy. Chaque refus est inscrit au journal
`portal/data/auth.log` (événement `forbidden`).

L'espace d'un compte limité n'a ni le menu du portail ni la palette de commandes : un bandeau avec
le nom de ses clients, le parc et la déconnexion. La mention du logiciel et le lien vers son code
source restent en pied de page.

Si la licence de la console ne couvre plus `msp`, les comptes limités n'accèdent plus à rien,
plutôt que de voir tout le parc. Les comptes non limités ne sont pas concernés.

## Ce qui ne change pas

La console ne reçoit toujours que des compteurs (ni adresse, ni nom de machine) et n'appelle
jamais une sonde. Un client qui veut enquêter ouvre le portail de sa propre sonde, avec un compte
créé sur cette sonde.
