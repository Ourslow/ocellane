# Ocellane — identité visuelle

Référence unique pour le nom, le logo, les couleurs, la typographie et le ton. Le portail (`portal/static/img/`), le site (`site/assets/img/`) et le README utilisent des copies des fichiers de ce dossier : modifier ici, puis recopier (`make brand-sync`).

## Nom

- **Ocellane** s'écrit en un mot, initiale majuscule dans un texte, tout en minuscules dans le logo. Jamais « Ocellane Portal » ni « Ocellane v2 » dans l'interface : le numéro de version vient du fichier `VERSION` et s'affiche à part.
- Le nom vient d'*ostinato* : un motif qui se répète. Le trafic normal d'un réseau est ce motif ; la sonde repère ce qui en sort.
- Dans le code, le nom est lu depuis `portal/config.py` (`PRODUCT_NAME`, global Jinja `product`).
- Signature : **Observabilité réseau et détection, sur site.** Accroche longue (site) : *Voir et protéger son réseau, sans SOC et sans budget grand compte.*

## Logo

| Fichier | Usage |
|---|---|
| `logo-mark.svg` | Symbole seul (boucle carrée et point, sur carré arrondi). Barre latérale, avatar, icône d'application. Taille minimale 16 px. |
| `logo.svg` | Logo complet sur fond sombre : la boucle tient lieu de « o », suivie de « cellane » et de la signature. En-têtes, documents, site. |
| `logo-light.svg` | Même composition pour fond clair (rapports imprimés, présentations claires). |
| `favicon.svg` | Icône d'onglet 32 px, trait épaissi. |

Le symbole est une boucle aux angles arrondis, ouverte dans un coin : le trafic tourne, toujours le même motif. Dans l'ouverture, un point : le paquet que la sonde saisit au passage. Ne pas le déformer, le fermer, le faire pivoter, le recolorer hors palette, ni l'accoler à un autre logo.

Espace de protection : la moitié de la hauteur du symbole sur chaque côté. Dans le logo complet, la boucle remplace la lettre « o » : ne pas écrire « o » à côté d'elle.

## Couleurs

| Rôle | Sombre (défaut) | Clair |
|---|---|---|
| Fond | `#0a0e16` | `#f6f8fa` |
| Surface | `#0e1420` / `#121a29` | `#ffffff` |
| Cobalt (couleur de marque, boucle, boutons) | `#3b5bdb` | `#2f4ac0` |
| Accent lisible (liens, valeurs clés sur fond sombre) | `#7c9bff` | `#3b5bdb` |
| Accent vif (survol) | `#a9bdff` | `#2f4ac0` |
| Or (point du logo uniquement) | `#f2c14e` | `#c98a00` |
| Texte fort | `#e6f1f5` | `#0a0e16` |
| Texte atténué | `#7f97a6` | `#5b6b78` |
| Critique / Moyen / Faible | `#f85149` / `#e3b341` / `#79c0ff` | idem |

Le cobalt est réservé à la marque et à l'accent. L'or ne sert qu'au point du logo : jamais pour un bouton, un lien ou un état, afin de ne pas se confondre avec le jaune « moyen ». Les états de sévérité gardent leurs trois couleurs partout (portail, Grafana, site) et le rouge n'est jamais une couleur de marque.

## Typographie

- **Inter** (400, 500, 600, 700) pour l'interface et le site ; **JetBrains Mono** pour les valeurs techniques (IP, ports, identifiants, code). Les deux sont vendorisées : aucune police externe.
- Titres en graisse 700, interlettrage légèrement resserré (−0.01 em). Chiffres clés en Inter 600 avec `font-variant-numeric: tabular-nums`.

## Ton

- Français, vouvoiement, phrases courtes, pas de superlatifs. On dit ce que le produit fait et ce qu'il ne fait pas (pas de qualification ANSSI, pas de 40 Gb/s).
- Jamais de nom d'employeur, d'école, de client ni d'éditeur nommé dans le produit et sur le site ; les comparaisons publiques se font par famille de solutions.
- Vocabulaire fixé : *sonde* (pas « appliance »), *portail* (pas « dashboard » pour l'ensemble), *édition Community / Pro*, *flux*, *temps de réponse applicatif (ART)*, *hostgroup*.
