# Parc de sondes (console multi-sondes)

Édition Pro, clé de licence `fleet`. Une **console** affiche sur une seule page l'état de plusieurs
sondes Ocellane : santé, alertes, incidents, équipements inconnus, version, licence. Elle résume,
puis renvoie vers le portail de la bonne sonde pour enquêter. Elle ne remplace pas ce portail et ne
peut pas agir sur une sonde.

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
| `FLEET_WEBHOOK_URL` | celui des seuils | Console : webhook prévenu quand une sonde devient muette, puis à son retour |

## Rattacher une sonde

1. **Console**, page *Parc de sondes*, « Ajouter une sonde » : client, site et, si on veut un lien
   direct, adresse du portail de la sonde. La console affiche un **code d'appairage** valable
   15 minutes, utilisable une fois, montré une seule fois.
2. **Sonde**, page *Parc de sondes* : adresse de la console et code. La sonde échange le code contre
   un jeton qui lui est propre, rangé dans `portal/data/fleet.json` (droits 0600), et envoie
   aussitôt son premier résumé.
3. La sonde apparaît « en ligne » dans la console.

En ligne de commande, à la place de l'étape 2, avec le compte qui fait tourner le portail :

```bash
make fleet-join CONSOLE=https://console.exemple.fr CODE=XXXX-XXXX-XXXX
make fleet-status
```

La console ne garde que l'empreinte du code et du jeton. « Nouveau code » (icône clé) sert quand le
code a expiré ou que la sonde a été réinstallée : l'ancien jeton cesse d'être accepté. « Révoquer »
refuse immédiatement les résumés de la sonde et libère sa place. Sur la sonde, « Détacher » arrête
l'envoi.

Pour plusieurs sondes à la fois, sans passer par l'assistant de chacune : [Lot de sondes préconfigurées](lot-de-sondes.md).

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

## Sonde muette

Chaque minute, la console compare l'heure de la dernière remontée de chaque sonde au délai « muette »
(3 intervalles d'envoi). Quand une sonde le dépasse, la console l'écrit dans le *Journal du parc*,
en bas de la page, et envoie un message sur le webhook (`FLEET_WEBHOOK_URL`, sinon celui des
seuils), une seule fois par silence. Le retour de la sonde est signalé de la même façon, avec la
durée du silence. Format du message : `{"text": "[Ocellane] Sonde muette : client / site (…)"}`.
Une sonde en attente ou révoquée n'est jamais signalée. Une sonde dégradée ne déclenche pas de
message : elle apparaît en tête du parc.

## Installer une console seule

Pour une console sur une machine à part, sans sonde, `pro/console/` fournit deux conteneurs : le
portail en `FLEET_ROLE=console` et le proxy HTTPS, sans moteur de capture ni Elasticsearch.

```bash
cd pro/console
cp console.env.example .env      # adresse publique, mot de passe, secret, licence, webhook
docker compose -f docker-compose.console.yml up -d --build
```

- `OCELLANE_PUBLIC_URL` est l'adresse que les sondes appellent. Seul le port 443 doit leur être
  ouvert (le port 80 sert à obtenir un certificat public).
- `OCELLANE_TLS=internal` crée un certificat signé par une autorité locale. Récupérez-la et
  donnez-la à chaque sonde (`FLEET_CA_FILE`) :
  `docker exec ocellane-console-caddy cat /data/caddy/pki/authorities/local/root.crt > console-ca.crt`
- Le parc, les résumés, les comptes et la licence sont dans le volume `console-data` : c'est lui
  qu'il faut sauvegarder.
- Une console seule ouvre directement sur le parc. Les autres pages du portail (flux, alertes…)
  restent au menu mais sont vides, et la page *Statut* y montre des services absents : il n'y a pas
  de sonde sur cette machine.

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
| `portal/data/fleet/events.jsonl` | console | Journal du parc : sondes muettes, retours |
| `portal/data/fleet.json` | sonde | Adresse de la console, jeton, dernier envoi |

`GET /api/fleet` (compte du portail) rend le parc en JSON.

## Limites connues

- Pas de recherche dans les données de plusieurs sondes : la console ne les a pas.
- Pas de connexion unique : on se connecte à chaque sonde avec son propre compte.
- Les signatures les plus fréquentes sont calculées sur les 500 alertes les plus récentes.
- Vérifié avec une console en conteneurs et son certificat interne, sonde et console sur la même
  machine. Pas encore sur deux machines de réseaux différents.
