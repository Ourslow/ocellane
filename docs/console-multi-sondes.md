# Parc de sondes (console multi-sondes)

Édition Pro, clé de licence `fleet`. Une **console** affiche sur une seule page l'état de plusieurs
sondes Ocellane : santé, alertes, incidents, équipements inconnus, version, licence. Elle résume,
puis renvoie vers le portail de la bonne sonde pour enquêter. Elle ne remplace pas ce portail et ne
peut pas agir sur une sonde.

> Livré : appairage, envoi et réception des résumés, page *Parc de sondes* regroupée par client,
> fiche d'une sonde avec son historique. L'alerte « sonde muette » sur un webhook et le fichier
> Compose d'une console seule viennent ensuite.

## Principe

- Chaque sonde **pousse** son résumé vers la console, en HTTPS sortant, toutes les 5 minutes. Aucun
  port n'est à ouvrir du côté de la sonde ; une sonde derrière un NAT fonctionne.
- Un résumé pèse quelques kilo-octets (16 Ko au plus) et ne contient que des compteurs et des
  libellés : **ni adresse IP, ni nom de machine, ni domaine**. Les données détaillées restent sur la
  sonde.
- La console n'appelle jamais une sonde.

## Activer les rôles

Dans le `.env`, puis redémarrer le portail :

| Valeur | Effet |
|---|---|
| `FLEET_ROLE=` (défaut) | Rien ne change : sonde seule |
| `FLEET_ROLE=probe` | Cette sonde peut se rattacher à une console et lui envoyer son résumé |
| `FLEET_ROLE=console` | Ce portail reçoit les résumés et affiche le parc |
| `FLEET_ROLE=probe,console` | Les deux : une sonde sert aussi de console (petit parc) |

| Variable | Défaut | Rôle |
|---|---|---|
| `FLEET_PUSH_SECONDS` | `300` | Intervalle d'envoi (60 au minimum). À régler à l'identique sur la console, qui en déduit le délai « muette » |
| `FLEET_CA_FILE` | vide | Fichier de l'autorité de certification, quand la console a un certificat interne |

## Rattacher une sonde

1. **Console**, page *Parc de sondes*, « Ajouter une sonde » : client, site et, si on veut un lien
   direct, adresse du portail de la sonde. La console affiche un **code d'appairage** valable
   15 minutes, utilisable une fois, montré une seule fois.
2. **Sonde**, page *Parc de sondes* : adresse de la console et code. La sonde échange le code contre
   un jeton qui lui est propre, rangé dans `portal/data/fleet.json` (droits 0600), et envoie
   aussitôt son premier résumé.
3. La sonde apparaît « en ligne » dans la console.

La console ne garde que l'empreinte du code et du jeton. « Nouveau code » (icône clé) sert quand le
code a expiré ou que la sonde a été réinstallée : l'ancien jeton cesse d'être accepté. « Révoquer »
refuse immédiatement les résumés de la sonde et libère sa place. Sur la sonde, « Détacher » arrête
l'envoi.

## Contenu d'un résumé

| Bloc | Contenu |
|---|---|
| Identité | Version d'Ocellane et de l'extension Pro, heure de la sonde |
| Santé | État global et état de chaque service contrôlé (nom, état), sans adresse |
| Alertes | Nombre sur 24 h, par sévérité, et les 5 signatures les plus fréquentes |
| Incidents | Nombre sur 24 h, nombre encore ouverts, date du plus récent |
| Équipements | Taille du registre, inconnus à qualifier, nouveaux sur 24 h (si le registre est en service) |
| Trafic | Volume sur 24 h |
| Licence | Client, date d'expiration, état |

La console ne conserve que ces champs : tout autre champ reçu est ignoré.

## États d'une sonde

| État | Signification |
|---|---|
| en ligne | Résumé récent, tous les services contrôlés répondent |
| dégradée | Résumé récent, au moins un service en défaut (les services obligatoires en défaut sont nommés) |
| muette | Aucun résumé depuis 3 intervalles d'envoi (15 minutes par défaut) |
| en attente | Déclarée, pas encore de résumé reçu |
| révoquée | Jeton retiré depuis la console |

## Écrans

**Parc** (`/fleet`). Quatre compteurs en tête, puis les sondes regroupées par client. Chaque client
a sa ligne de totaux : sondes en ligne, sondes à traiter, alertes critiques, incidents ouverts,
équipements inconnus. Les clients qui demandent une action viennent en premier, et dans chaque
client les sondes muettes, puis dégradées, puis celles qui ont des alertes critiques. Trois filtres :
client, état (« À traiter » réunit muettes et dégradées) et texte libre. Les compteurs d'une sonde
muette ne sont plus additionnés aux totaux : ils datent.

**Fiche d'une sonde** (`/fleet/<id>`, en cliquant sur le site). État, compteurs de la dernière
remontée, puis trois courbes sur 7 jours : alertes par sévérité, incidents ouverts et équipements
inconnus, volume de trafic. Un point par heure (le dernier résumé reçu dans l'heure) ; chaque
valeur porte sur les 24 heures qui précèdent. La fiche donne aussi le détail des contrôles de santé,
les signatures les plus fréquentes, la version et la licence de la sonde. Un administrateur y
renomme la sonde, la change de client ou corrige l'adresse de son portail, sans toucher à son jeton
ni à son historique. `GET /api/fleet/<id>/history` rend la même chose en JSON.

**Sur chaque sonde**, la page *Statut* affiche une ligne « Console » : console de rattachement et
ancienneté de la dernière remontée, ou l'erreur du dernier envoi.

## Sécurité

- La sonde n'accepte qu'une console en HTTPS et vérifie son certificat. Seule exception : une
  console sur la machine elle-même (`http://127.0.0.1…`), pour un essai local.
- Les deux points d'entrée appelés par les sondes (`/api/fleet/pair`, `/api/fleet/ingest`) ne
  passent pas par la session du portail : le premier exige un code à usage unique, le second le
  jeton d'une sonde appairée. Débit limité, taille limitée à 16 Ko.
- Un jeton de sonde ne permet qu'une chose : écrire le résumé de cette sonde. Il ne lit rien.
- Un résumé daté de plus de 10 minutes d'écart avec l'horloge de la console, déjà reçu ou plus
  ancien que le dernier est refusé. Gardez les machines à l'heure (NTP).
- Tout compte voit le parc ; seul un administrateur ajoute, révoque, rattache ou détache.

## Licence

La console lit le champ `sensors` de sa licence. Quand `LICENSE_ENFORCE=true`, un appairage au-delà
de ce nombre est refusé, de même que tout nouvel appairage une fois la licence expirée ; les sondes
déjà rattachées continuent de remonter. Tant que `LICENSE_ENFORCE=false`, le nombre est affiché
sans être imposé. Chaque sonde rattachée a besoin de la fonction `fleet` dans sa propre licence.

## Fichiers

| Fichier | Où | Contenu |
|---|---|---|
| `portal/data/fleet/registry.json` | console | Sondes, empreintes des jetons, dernier résumé de chacune |
| `portal/data/fleet/summaries/<id>.jsonl` | console | Résumés reçus, gardés 30 jours |
| `portal/data/fleet.json` | sonde | Adresse de la console, jeton, dernier envoi |

`GET /api/fleet` (compte du portail) rend le parc en JSON.

## Limites connues

- Pas de recherche dans les données de plusieurs sondes : la console ne les a pas.
- Pas de connexion unique : on se connecte à chaque sonde avec son propre compte.
- Les signatures les plus fréquentes sont calculées sur les 500 alertes les plus récentes.
- Non vérifié à ce jour sur deux machines de réseaux différents ni avec un certificat interne.
