# Veille CVE

Site de veille sur les vulnérabilités de sécurité, en français.
Les alertes du **CERT-FR (ANSSI)**, du **NVD (NIST)** et du catalogue **CISA KEV** sont
regroupées, filtrées selon les produits choisis, puis résumées automatiquement en français.

- **Alertes** : liste filtrable avec recherche, période (7 jours à 2 ans), sévérité, suivi,
  exploitation active, et pagination de 10 à 1000 alertes par page.
- **Sélection des produits** : page dédiée pour choisir les systèmes et logiciels à surveiller,
  avec, pour chaque produit, la liste de toutes ses CVE et son flux RSS.
- **Fiche d'une alerte** : résumé, impact, versions concernées, correctif, contournement,
  suivi (à traiter / patché / non concerné, commentaire) et sources cliquables.
- **Thèmes** : pastille en bas à droite pour choisir parmi 26 thèmes clairs et sombres
  (choix mémorisé dans le navigateur).
- **Flux RSS** : un flux global (`data/rss/global.xml`) et un flux par produit
  (`data/rss/<produit>.xml`). Le bouton « Exporter mes flux RSS (OPML) » de la page Sélection
  télécharge la liste des flux des produits cochés, à importer d'un coup dans un lecteur RSS.

## Fonctionnement

```
GitHub Actions (toutes les heures)
  ├─ CERT-FR : flux RSS + bulletins JSON (alertes et avis)
  ├─ NVD     : API CVE 2.0 (descriptions, scores CVSS, versions touchées)
  ├─ CISA KEV: vulnérabilités activement exploitées
  ├─ Gemini  : fiche en français rédigée à partir de ces sources
  └─ écrit les fichiers JSON et RSS → branche « donnees » → GitHub Pages
```

Le site est entièrement statique : il lit les fichiers JSON produits par la collecte.
La sélection des produits et le suivi sont enregistrés **dans le navigateur** (localStorage) :
ils ne sont jamais publiés. Le bouton « Exporter le suivi » permet de les sauvegarder.

Les données collectées sont sur la branche `donnees`, réécrite à chaque collecte (un seul
commit), pour que l'historique Git du dépôt ne grossisse pas.

## Mise en service

1. **Activer GitHub Pages** : *Settings → Pages → Build and deployment → Source :
   GitHub Actions*.
2. **Ajouter les clés** (facultatif) dans *Settings → Secrets and variables → Actions →
   New repository secret* :
   | Nom | Rôle | Où l'obtenir |
   |---|---|---|
   | `GEMINI_API_KEY` | résumés en français | [Google AI Studio](https://aistudio.google.com/apikey), palier gratuit |
   | `NVD_API_KEY` | collecte NVD plus rapide | [NVD](https://nvd.nist.gov/developers/request-an-api-key), gratuit |

   Sans clé Gemini, les fiches affichent les textes bruts des sources.

   **Coût :** la clé Gemini reste gratuite tant que la facturation n'est pas activée sur son
   projet Google Cloud (vérifiable dans Google AI Studio, page *API keys* → colonne *Plan* :
   « Free »). Au-delà du quota gratuit, Google refuse simplement les requêtes (erreur 429) et
   les résumés reprennent plus tard ; rien n'est facturé.
3. **Lancer la première collecte** : onglet *Actions → Collecte et publication →
   Run workflow*. Elle se relance ensuite toutes les heures.

### Résumés automatiques

- Chaque collecte horaire rédige de nouveaux résumés, dans la limite du quota gratuit,
  de l'alerte **la plus récente à la plus ancienne**.
- Dans les listes, le badge « ✓ Résumé » ou « Sans résumé » indique si la fiche est rédigée.
  En attendant le résumé, la fiche affiche les textes des sources.

La première collecte remonte l'historique sur 2 ans (bulletins CERT-FR un par un, puis NVD).
Cela prend quelques heures, réparties sur plusieurs collectes. Les alertes récentes
apparaissent dès la première. Les résumés Gemini sont générés progressivement, du plus récent au
plus ancien, dans la limite du palier gratuit.

### Réglages facultatifs (*Settings → Secrets and variables → Actions → Variables*)

| Variable | Défaut | Rôle |
|---|---|---|
| `GEMINI_MODEL` | `gemini-flash-latest` | modèle Gemini utilisé |
| `GEMINI_MODEL_SECOURS` | `gemini-3.5-flash,gemini-3.6-flash,gemini-flash-lite-latest,…` | modèles essayés dans l'ordre si le précédent est surchargé ou à court de quota |
| `GEMINI_MODEL_TRADUCTION` | `gemini-3.5-flash-lite,gemini-3.1-flash-lite,…` | modèles utilisés pour traduire titres et descriptions |
| `GEMINI_JOURS` | `0` (toutes) | âge maximal des alertes résumées |
| `SITE_URL` | `https://<compte>.github.io/<depot>/` | adresse du site (liens des flux RSS) |

## Ajouter un produit au catalogue

Modifier `site/catalog.json` et ajouter une entrée :

```json
{"id": "postgresql", "nom": "PostgreSQL", "editeur": "PostgreSQL", "categorie": "Serveurs et services",
 "cpe": ["cpe:2.3:a:postgresql:postgresql"], "certfr": ["PostgreSQL"], "motscles": ["\\bPostgreSQL\\b"]}
```

- `cpe` : préfixes CPE 2.3 tels qu'utilisés par le NVD (chercher le produit sur
  [nvd.nist.gov/products/cpe](https://nvd.nist.gov/products/cpe/search)).
- `certfr` : expressions cherchées dans le titre et les systèmes affectés des bulletins CERT-FR.
- `motscles` : expressions cherchées dans la description NVD quand la CVE n'a pas encore de CPE.
- `mode` (facultatif) : `union` ajoute toujours les correspondances CERT-FR (distributions Linux),
  `motscles` se base seulement sur le texte (produits sans CPE propre, comme Hyper-V).

Quand le catalogue change, la collecte suivante le détecte et reparcourt automatiquement
l'historique CERT-FR et NVD (environ une heure), pour retrouver les alertes passées du nouveau
produit. Les résumés et traductions déjà faits sont conservés.

## Développement local

```bash
python3 tests/simulation.py site/data      # données simulées, sans réseau
cd site && python3 -m http.server 8000     # puis ouvrir http://localhost:8000
```

Collecte réelle (réseau nécessaire) :

```bash
python3 scripts/update.py --minutes 10
```

Le collecteur n'utilise que la bibliothèque standard de Python (3.10 ou plus).

## Limites

- La correspondance se fait par produit et version majeure, pas par version exacte :
  chaque fiche indique les versions concernées pour vérifier si un correctif est nécessaire.
- Les résumés sont générés automatiquement : ils sont signalés comme tels et doivent être
  vérifiés dans les sources citées.
- Pour un dépôt public, GitHub suspend les tâches planifiées après 60 jours sans activité sur
  le dépôt : il suffit alors de les réactiver dans l'onglet *Actions*.
