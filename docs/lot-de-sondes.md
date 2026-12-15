# Lot de sondes préconfigurées (édition Pro)

Pour mettre en service plusieurs sondes sans répondre à l'assistant sur chacune : la console prépare
un **fichier de réponses** par sonde, la machine virtuelle le lit à son premier démarrage,
s'installe seule et se rattache à la console. Fonction de l'édition Pro, couverte par la clé de
licence `fleet`, comme le [parc de sondes](console-multi-sondes.md).

## Principe

```
Console (page Parc de sondes)            Machine virtuelle de la sonde
  « Préparer un lot de sondes »            premier démarrage
        │                                        │
        ├─ déclare chaque sonde                  ├─ trouve le fichier de réponses
        └─ archive à télécharger ──support──▶    ├─ installe la sonde (10 à 20 min)
           un fichier par sonde                  └─ se rattache à la console
```

La console n'appelle jamais une sonde : le fichier voyage sur un support (image ISO attachée à la
machine, clé USB), et c'est la sonde qui contacte la console en HTTPS sortant.

## 1. Préparer le lot sur la console

Page *Parc de sondes*, carte « Préparer un lot de sondes » (administrateurs) :

| Champ | Rôle |
|---|---|
| Sondes du lot | une par ligne, `client ; site`, 50 au plus. Une troisième valeur donne l'adresse publique du portail de la sonde (`client ; site ; https://sonde.exemple.fr`). Les lignes vides et celles qui commencent par `#` sont ignorées. |
| Adresse de cette console | telle que les sondes la joindront, en HTTPS. |
| Profil | `lite`, `full` ou `lab` ([Profils](profils.md)), le même pour tout le lot. |
| Interface de capture | `auto` choisit la première carte réseau qui n'est pas l'accès à la machine ; sinon son nom (`ens19`). |
| Codes valables | de 1 à 90 jours (30 par défaut) : le délai pour démarrer les sondes. |
| Certificat de l'autorité | au format PEM, seulement si le certificat de la console n'est pas reconnu publiquement. |
| Licence à installer | facultatif : la licence Pro des sondes. Elle est vérifiée par la console avant d'être mise dans le lot. |

Le bouton déclare les sondes dans le parc (état « en attente ») et télécharge
`lot-sondes-<date>-<nombre>.zip`. Si une sonde est refusée (licence de la console, parc plein),
aucune n'est déclarée.

## 2. Contenu de l'archive

| Fichier | Contenu |
|---|---|
| `lot.csv` | la liste du lot : client, site, identifiant, dossier, code d'appairage, fin de validité, compte et mot de passe administrateur |
| `sondes/<nom>/ocellane-answers.json` | le fichier de réponses de chaque sonde |
| `faire-les-supports.sh` | fabrique `sondes/<nom>.iso` pour chaque sonde (`genisoimage` ou `xorriso`) |
| `LISEZMOI.txt` | la marche à suivre |

Chaque sonde reçoit son propre mot de passe administrateur (20 caractères, tirés au hasard) et son
propre code d'appairage.

> **L'archive contient des secrets.** La console ne garde ni les mots de passe ni les codes (elle
> n'en conserve que l'empreinte) : l'archive n'est proposée qu'une fois. Gardez-la dans un coffre,
> et supprimez les supports une fois les sondes en service.

## 3. Démarrer une sonde

1. `./faire-les-supports.sh` produit une image ISO par sonde, de volume `OCELLANE-CFG`.
2. Importez la [machine virtuelle](vm.md) et attachez-lui l'image de la sonde comme lecteur CD.
   Sur un boîtier physique, copiez `ocellane-answers.json` à la racine d'une clé USB dont le volume
   s'appelle `OCELLANE-CFG`.
3. Démarrez. La console de la machine affiche « installation automatique en cours ». La sonde
   s'installe avec les réponses du fichier, inscrit `FLEET_ROLE=probe`, échange son code contre son
   jeton et envoie son premier résumé.
4. Détachez le support. La sonde passe « en ligne » dans le parc.

Autre voie, pour une image que vous construisez vous-même : déposer le fichier dans
`/etc/ocellane/answers.json`. Il a priorité sur un support, et il est effacé après l'installation.

Le fichier n'est lu qu'au premier démarrage : une fois la sonde installée, un support resté attaché
n'a plus aucun effet.

## Si quelque chose ne va pas

| Situation | Ce qui se passe |
|---|---|
| Pas de fichier de réponses | l'assistant habituel démarre (port 8443), comme sur une machine seule |
| Fichier refusé (mot de passe trop court, interface inconnue, version) | rien n'est installé ; la raison est dans le journal, l'assistant prend le relais |
| L'installation échoue | l'assistant prend le relais ; la cause est à la fin de `install.log` |
| Console injoignable | la sonde est installée ; six essais à 30 secondes d'intervalle, puis la console de la machine indique « non rattachée » |
| Code expiré ou déjà utilisé | la sonde est installée, non rattachée |

Journal : `/var/lib/ocellane-firstboot/unattended.log` (sans mot de passe ni code). Pour rattacher
après coup, « Nouveau code » sur la console, puis sur la sonde :

```bash
cd /opt/ocellane && make fleet-join CONSOLE=https://console.exemple.fr CODE=XXXX-XXXX-XXXX
```

## Format du fichier de réponses

```json
{
  "version": 1,
  "probe": {"id": "p1a2b3c4d", "customer": "Cabinet Durand", "site": "Agence Lyon"},
  "iface": "auto",
  "profile": "lite",
  "password": "…",
  "public_url": "",
  "console": {"url": "https://console.exemple.fr", "code": "XXXX-XXXX-XXXX", "ca_pem": "…"},
  "license_key": "NW1.…"
}
```

`probe` est indicatif (il sert au journal). `console` et `license_key` sont facultatifs : sans
`console`, la sonde s'installe sans se rattacher. Les valeurs passent les mêmes contrôles que
celles de l'assistant ; une valeur refusée arrête tout avant l'installation.

## Sécurité

- Le fichier de réponses vaut un accès administrateur à la sonde et un droit de rattachement à la
  console : traitez le support comme un mot de passe.
- Un code d'appairage ne sert qu'une fois. Un support copié après le premier démarrage ne permet
  pas de rattacher une autre machine ; « Révoquer » sur la console écarte une sonde douteuse.
- Le support est monté en lecture seule, sans exécution ; seul `ocellane-answers.json` y est lu
  (64 Ko au plus).
- Le mot de passe du lot est celui du compte `admin` du portail et du compte `ocellane` de la
  machine : changez-le si la sonde est remise à un tiers.

## Fichiers

| Fichier | Rôle |
|---|---|
| `pro/ocellane_pro/provision.py` | préparation du lot sur la console (`POST /fleet/batch`) |
| `pro/firstboot/unattended.py` | installation sans assistant, sur la machine virtuelle |
| `pro/firstboot/ocellane-unattended.service` | unité lancée avant l'assistant ; `make ova` l'active quand l'édition Pro est dans l'image |

## Limites connues

- Un seul profil et une seule règle d'interface par lot.
- La machine obtient son adresse par DHCP : le fichier de réponses ne règle pas d'adresse fixe.
- Le nom de la machine reste `ocellane` ; le client et le site sont ceux de la console.
