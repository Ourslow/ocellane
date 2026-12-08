# Site produit (GitHub Pages)

Site statique, sans framework ni CDN — HTML + CSS + un peu de JS, polices vendorées, captures du portail.

- Deux pages : `index.html` (accueil court : ce que ça fait, pour qui, comment démarrer, éditions) et `technique.html` (fonctions, architecture, installation, positionnement, limites, FAQ)
- Publié par `.github/workflows/pages.yml` à chaque push touchant `site/` → https://ourslow.github.io/ocellane/
- Aperçu local : `python3 -m http.server 8080 --directory site` puis http://localhost:8080
- Captures : `assets/img/*.webp` (portail nourri de données de démonstration uniquement, procédure dans `community/captures/README.md`)
