# Contribuer à Ocellane

Merci de votre intérêt. Les retours de terrain (« ça ne marche pas sur mon réseau », « il manque cette vue ») sont aussi utiles que le code.

## Avant de commencer

- **Question, idée, retour de terrain** : ouvrez une [issue](https://github.com/Ourslow/ocellane/issues/new/choose). Ce qui est prévu est dans la [feuille de route](ROADMAP.md).
- **Bug** : ouvrez une issue avec la version, le mode de déploiement, ce que vous attendiez et ce que vous avez vu. Joignez la sortie de `make health`.
- **Nouvelle fonction** : ouvrez d'abord une issue pour en discuter, surtout si elle touche l'architecture ou ajoute un service.
- **Vulnérabilité** : jamais en issue publique, voir [SECURITY.md](SECURITY.md).

## Environnement de développement

```bash
git clone https://github.com/Ourslow/ocellane.git && cd ocellane
python3 -m venv .venv && . .venv/bin/activate
pip install -r portal/requirements.txt pytest ruff
make test lint
```

Le portail se lance sans la pile complète (les services absents s'affichent comme injoignables). Pour la pile complète, voir le [README](README.md).

## Conventions

- **Langue** : documentation, configuration et textes de l'interface en français ; code, noms de variables et de fonctions en anglais.
- **Python** : `ruff check portal scripts simulate-traffic.py` doit passer ; une fonction nouvelle vient avec son test dans `portal/tests/` ou `tests/`.
- **Templates** : pas de gestionnaire `onclick=` inline, chaque `<script>` porte `nonce="{{ csp_nonce }}"` (Content-Security-Policy, vérifié par `test_csp.py`).
- **Conteneurs** préfixés `ocellane-` ; index Elasticsearch `{moteur}-{date}`.
- **Règles locales** : SID Snort 1000001-1000999, SID Suricata 2000001-2000999.
- **Données** : aucune capture réelle, adresse IP publique réelle, nom de client ou secret dans le dépôt. Utilisez les plages de documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) et `simulate-traffic.py`.
- **Édition Pro** : le dépôt Community ne contient pas de code Pro. Une fonction Community ne dépend jamais de l'extension Pro ; voir [docs/edition-pro.md](docs/edition-pro.md).

## Pull requests

1. Une PR par sujet, branche à partir de `main`.
2. Décrivez le problème, la solution, et comment vous avez testé (tests, labo, PCAP de démonstration).
3. `make test lint` passe en local ; la CI le vérifie.
4. Mettez à jour la documentation concernée et le `CHANGELOG.md` (section « Non publié »).

## Licence des contributions

Ocellane est sous AGPL v3 ou ultérieure. En proposant une contribution, vous acceptez qu'elle soit publiée sous cette licence et vous certifiez en avoir le droit, selon le [Developer Certificate of Origin](https://developercertificate.org/) : signez vos commits avec `git commit -s`.

Le mainteneur distribue aussi une édition Pro sous une autre licence. Une contribution au dépôt Community reste dans le dépôt Community, sous AGPL v3.

## Code de conduite

Soyez courtois et précis. Les messages agressifs, discriminants ou hors sujet sont supprimés.
