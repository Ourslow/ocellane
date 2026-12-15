# Mode prestataire : clients et espaces clients (édition Pro)

Un prestataire qui suit plusieurs clients depuis une [console multi-sondes](console-multi-sondes.md)
peut ouvrir à chaque client un accès en lecture seule qui ne montre que ses sondes, limiter
les techniciens de son équipe aux clients qu'ils suivent, et mettre sa propre marque sur les
portails et les rapports. Clé de licence : `msp` (avec `fleet`).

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

## Marque blanche

Page **Marque** (administrateur) : nom affiché, accroche, couleur principale, logo, courriel et
téléphone du support, pied de page des documents.

| Endroit | Ce qui change |
|---|---|
| Portail (menu, titre de l'onglet, boutons) | nom, accroche, logo, couleur |
| Page de connexion | nom, accroche, logo, couleur, contact du support |
| Espace client | nom, logo, couleur, contact du support |
| Rapport exécutif (page et PDF) | couverture, couleurs, pied de page |
| Rapports d'inventaire et de conformité, dossier de preuves | en-tête avec logo et contact, pied de page |
| Grafana, Kibana et les autres outils | rien |

- **Logo** : PNG ou JPEG, 256 Ko au plus. Le SVG est refusé, car il peut contenir du script. Dans
  les documents convertis en PDF, le logo est intégré au fichier, sans téléchargement.
- **Couleur** : au format `#rrggbb`, avec un contraste d'au moins 3:1 sur le fond sombre du portail.
  La teinte foncée des boutons et de la couverture des rapports est calculée pour rester lisible
  sous un texte blanc.
- **Mention du logiciel** : « Propulsé par Ocellane », la licence et le lien vers le code source
  restent en pied de page. La licence AGPL de l'édition Community demande que l'interface donne
  accès à ces mentions.
- **Retirer la marque** ramène celle du produit.

Fichiers : `portal/data/branding/brand.json` et `logo.png` ou `logo.jpg`.

### Diffusion aux sondes

La marque réglée sur la console descend vers les sondes du parc, sans que la console appelle une
sonde :

1. La console répond à chaque remontée par l'empreinte de sa marque.
2. Si l'empreinte a changé, la sonde télécharge la marque avec son jeton (`GET /api/fleet/brand`),
   vérifie le nom, la couleur et le logo, puis l'enregistre. Une marque reçue invalide est ignorée.
3. Le portail de la sonde et ses PDF l'affichent aussitôt. Si la console retire sa marque, la
   sonde revient à celle du produit à la remontée suivante.

Une marque réglée sur la sonde elle-même passe avant celle de la console. `FLEET_BRAND=off` dans
le `.env` d'une sonde refuse la marque de la console. La sonde n'a pas besoin de la clé `msp` pour
afficher la marque reçue : c'est la licence de la console qui la couvre.

## Ce qui ne change pas

La console ne reçoit toujours que des compteurs (ni adresse, ni nom de machine) et n'appelle
jamais une sonde. Un client qui veut enquêter ouvre le portail de sa propre sonde, avec un compte
créé sur cette sonde.
