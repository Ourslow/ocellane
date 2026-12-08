# Vidéo de présentation : script (2 minutes)

Une seule idée : **brancher, voir, comprendre une alerte**. Tournée sur la [démonstration](demo-en-ligne.md), donc uniquement avec des données fictives. Pas de musique forte, pas de voix off rapide : des sous-titres suffisent.

## Avant de tourner

- `make demo-up`, attendre que le portail affiche des données, plage sur **24 h**.
- Navigateur en 1920 × 1080, zoom 110 %, thème sombre, aucune autre fenêtre ni favori visible.
- Vérifier chaque écran du script une fois avant d'enregistrer : aucune adresse, aucun nom qui ne vienne du simulateur.
- Enregistrer l'écran seul, 30 images par seconde. Curseur lent, une action par plan.

## Plans

| Temps | À l'écran | Sous-titre |
|---|---|---|
| 0:00 – 0:08 | Logo, puis le terminal : `./install.sh` qui se termine sur l'adresse du portail | « Une machine, une copie du trafic, une commande. » |
| 0:08 – 0:25 | **Tableau de bord** : bandeau d'état, trafic, alertes, temps de réponse. Passer de 24 h à 7 j. | « Ce qui ralentit et ce qui menace, sur un seul écran. » |
| 0:25 – 0:45 | **Flux & performance** : qui consomme, temps de réponse par application, santé TCP. Clic sur une adresse. | « Qui consomme. Quelle application répond mal. Réseau ou serveur. » |
| 0:45 – 1:05 | **Équipements** : la liste, un score élevé, ses raisons. Filtrer sur « rdp ». | « Ce qu'il y a sur votre réseau, sans agent. Et ce qui pose problème, expliqué. » |
| 1:05 – 1:35 | **Alertes IDS** : cliquer la loupe d'une alerte critique. Fenêtre *Preuves* : le flux, le journal de la connexion, les autres alertes, les 5 minutes autour. | « Une alerte ? Ses preuves en un clic : le flux, les journaux, les paquets. » |
| 1:35 – 1:50 | **Incidents** : ouvrir un incident, la chaîne d'attaque. | « Les alertes liées deviennent un incident, dans l'ordre de l'attaque. » |
| 1:50 – 2:00 | Écran de fin : logo, « Open source. Chez vous. Aucune donnée ne sort. », adresse du dépôt | (pas de sous-titre) |

## Après le tournage

- Exporter en MP4 (H.264), 1080p, moins de 25 Mo si possible ; une version animée de 10 secondes (plans 2 et 5) pour le haut du README.
- Relire image par image les passages où une adresse ou un nom apparaît.
- Placer la vidéo en tête du README et du site, sous le logo.
