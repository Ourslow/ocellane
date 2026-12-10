# Machine virtuelle prête à l'emploi

Une image OVA d'Ocellane : on l'importe dans l'hyperviseur, on la démarre, on répond à quatre
questions dans le navigateur, et la sonde s'installe toute seule. Pas de ligne de commande, pas de
`git`, pas de mot de passe par défaut.

## Ce que contient l'image

| Élément | Détail |
|---|---|
| Système | Ubuntu 24.04 LTS (image cloud officielle, empreinte SHA-256 vérifiée à la construction) |
| Ocellane | le dépôt, dans `/opt/ocellane`, à la version de l'image |
| Docker | installé et activé ; les images des services sont téléchargées pendant l'installation |
| Assistant de premier démarrage | page HTTPS sur le port 8443, désactivée dès que l'installation a réussi |
| Matériel proposé | 4 vCPU, 16 Go de mémoire, disque de 60 Go, deux cartes réseau (administration, capture) |

L'image ne contient **aucun secret** : ni mot de passe, ni clé SSH d'hôte, ni identifiant de
machine. Tout est créé au premier démarrage, sur la machine qui démarre. Deux sondes issues de la
même image n'ont donc rien en commun. Le seul compte, `ocellane`, reste verrouillé tant que
l'assistant n'a pas fixé son mot de passe ; `root` est verrouillé.

## Importer la machine

**VMware (ESXi, Workstation)** : *Déployer un modèle OVF* (ou *Fichier › Ouvrir*), choisir le
fichier `.ova`, puis associer les deux réseaux :

- **Administration** : le réseau d'où vous joindrez le portail ;
- **Capture** : le groupe de ports qui reçoit la copie du trafic, avec le **mode promiscuité**
  autorisé.

**Proxmox VE** : copier le `.ova` sur l'hôte, puis :

```bash
tar -xf ocellane-<version>.ova
qm importovf 200 ocellane-<version>.ovf local-lvm
qm set 200 --net0 virtio,bridge=vmbr0 --net1 virtio,bridge=vmbr1 --cpu host
```

`vmbr0` est le pont d'administration, `vmbr1` celui de capture (port miroir ou TAP branché sur la
carte physique, voir [Déploiement physique](deploiement-physique.md)).

**VirtualBox** : *Fichier › Importer un appareil virtuel*. Mettre la seconde carte en *Accès par
pont* sur l'interface de capture, *Mode promiscuité : Tout autoriser*.

La mémoire et les processeurs se règlent avant le premier démarrage : 8 Go suffisent pour le
profil `lite` (voir [Profils](profils.md)).

## Premier démarrage

1. Démarrez la machine. La console affiche :

   ```
   Ocellane : premier démarrage
   Ouvrez  https://192.0.2.10:8443/  dans un navigateur du même réseau.
   Code d'installation : K7PM-3XQD
   Empreinte SHA-256 du certificat : AB:CD:…
   ```

   L'adresse est obtenue par DHCP sur la carte d'administration. Le navigateur signale un
   certificat auto-signé : c'est attendu ; l'empreinte affichée permet de vérifier que c'est le bon.

2. Ouvrez l'adresse et saisissez le **code d'installation**. Il est tiré au hasard sur la machine
   et ne sert qu'une fois. Après cinq codes faux, l'assistant se bloque une minute.

3. Répondez aux quatre questions :

   | Question | Conseil |
   |---|---|
   | Interface de capture | celle qui reçoit le trafic, sans adresse. L'assistant propose la carte qui n'est pas l'accès à la machine. |
   | Profil | `lite` pour commencer ; `full` ou `lab` ensuite si besoin ([Profils](profils.md)). |
   | Mot de passe administrateur | 12 caractères au moins. Il sert au compte `admin` du portail et au compte `ocellane` de la console et de SSH. |
   | Adresse publique (facultatif) | `https://sonde.exemple.fr` : tout passe alors par une seule adresse HTTPS. Sinon, le portail répond sur le port 5050. |

4. L'installation démarre (10 à 20 minutes selon la connexion : elle télécharge les images des
   services). La page suit le journal en direct, puis affiche le résultat de `make health` et le
   lien du portail.

5. L'assistant se ferme quinze minutes après la réussite et ne redémarre plus. La console n'affiche
   plus de code. En cas d'échec, la fin du journal donne la cause et le bouton *Corriger et
   relancer* revient au formulaire.

La machine a besoin d'un accès à Internet pendant l'installation (images Docker, règles de
détection, base GeoIP). Ensuite, elle fonctionne sans.

## Après l'installation

Connectez-vous en SSH avec le compte `ocellane` et le mot de passe choisi. Les commandes
habituelles s'utilisent depuis `/opt/ocellane` : `make health`, `make backup`, `make upgrade`
(voir le [guide complet](guide.md)). Le journal de l'installation reste dans
`/var/lib/ocellane-firstboot/install.log` (lisible par `root`), sans le mot de passe.

Pour refaire l'installation depuis l'assistant (machine de test, par exemple) :

```bash
sudo rm /var/lib/ocellane-firstboot/firstboot.done
sudo systemctl start ocellane-firstboot
```

## Construire l'image

L'image se construit sur une machine Linux (KVM conseillé ; sans KVM, la construction est plus
lente mais fonctionne) :

```bash
sudo apt install qemu-utils libguestfs-tools curl git
make ova                                        # dist/ocellane-<version>.ova et son empreinte
packaging/vm/build-ova.sh --disk-gb 120         # disque plus grand
packaging/vm/build-ova.sh --ref v2.2.0          # embarquer une version précise du dépôt
```

Le script télécharge l'image cloud Ubuntu 24.04, vérifie son empreinte, y installe Docker et le
dépôt, neutralise cloud-init, retire les clés SSH d'hôte et l'identifiant de machine, puis produit
un disque VMDK *stream-optimized* et l'enveloppe OVF (descripteur, manifeste SHA-256, disque).
L'empreinte de l'archive est écrite dans `dist/ocellane-<version>.ova.sha256`.

| Fichier | Rôle |
|---|---|
| `packaging/vm/build-ova.sh` | construction de l'image |
| `packaging/vm/ocellane.ovf.in` | descripteur OVF (matériel proposé, deux réseaux) |
| `packaging/vm/60-ocellane.yaml` | réseau : DHCP sur les cartes présentes, sans attendre la carte de capture |
| `packaging/vm/firstboot/` | assistant de premier démarrage (Python, bibliothèque standard) et ses unités systemd |

## Sécurité de l'assistant

- Il n'écoute que tant que la sonde n'est pas installée, en HTTPS (TLS 1.2 minimum, certificat
  propre à la machine).
- L'accès demande le code affiché sur la console : il faut avoir la main sur l'hyperviseur.
- Les formulaires sont protégés contre la falsification de requête (jeton lié à la session) ; les
  pages n'exécutent aucun script en ligne (Content-Security-Policy stricte).
- Les réponses sont validées avant usage (interface existante, profil connu, caractères du mot de
  passe) et transmises à `install.sh` comme arguments, jamais à travers un shell.
- Le compte `ocellane` utilise `sudo` avec son mot de passe. Pendant l'installation seulement, il
  en dispose sans mot de passe ; ce droit est retiré à la fin, réussie ou non.
