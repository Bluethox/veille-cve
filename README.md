# Veille CVE

Site de veille sur les vulnérabilités de sécurité, en français.
Toutes les CVE publiées ces **6 derniers mois** (NVD, CVE.org), les bulletins du **CERT-FR
(ANSSI)** et le catalogue **CISA KEV** sont regroupés et classés par catégorie, produit et
éditeur. Les alertes des produits du catalogue sont résumées automatiquement en français.

- **Alertes** : liste filtrable avec recherche (texte, CVE, produit, éditeur, nom de faille),
  période (aujourd'hui, hier, 7, 30, 90 jours, 6 mois), périmètre (toutes les CVE, ma sélection,
  produits du catalogue), catégorie, produit, éditeur, sévérité, suivi, exploitation active,
  et pagination de 10 à 1000 alertes par page.
- **Tableau de bord** : blocs ajoutables, déplaçables et redimensionnables (compteur, liste
  des dernières alertes, répartition par sévérité, failles exploitées), chacun avec ses
  catégories, produits, éditeurs et sa période (aujourd'hui, cette semaine, ce mois-ci).
  Le **mode affichage** (`tableau.html?kiosque=1`) est prévu pour un écran en mode kiosque :
  plein écran, sans menus, actualisé automatiquement toutes les 5 minutes. La disposition est
  enregistrée dans le navigateur, avec export et import en JSON.
- **Sélection des produits** : page dédiée pour choisir les systèmes et logiciels à surveiller,
  avec, pour chaque produit, la liste de toutes ses CVE et son flux RSS.
- **Fiche d'une alerte** : résumé, impact, versions concernées, correctif, contournement,
  suivi (à traiter / patché / non concerné, commentaire) et sources cliquables.
- **Documentation** : bouton « ? » en bas à gauche, qui ouvre l'aide à la section de la page
  en cours (`aide.html`).
- **Thèmes et logo** : pastille en bas à droite pour choisir parmi 27 thèmes clairs et sombres,
  et pour ajouter un logo affiché en haut à gauche (image enregistrée dans le navigateur
  uniquement, pour que le site public reste neutre).
- **Flux RSS** : un flux global (`data/rss/global.xml`) et un flux par produit
  (`data/rss/<produit>.xml`). Le bouton « Exporter mes flux RSS (OPML) » de la page Sélection
  télécharge la liste des flux des produits cochés, à importer d'un coup dans un lecteur RSS.

## Fonctionnement

```
GitHub Actions (toutes les heures)
  ├─ CERT-FR : flux RSS + bulletins JSON (alertes et avis)
  ├─ NVD     : API CVE 2.0, toutes les CVE (descriptions, CVSS, produits et versions touchés)
  ├─ CVE.org : éditeur, produits et titre déclarés à la publication (dépôt CVEProject/cvelistV5)
  ├─ CISA KEV: vulnérabilités activement exploitées
  ├─ Gemini  : fiche en français pour les CVE des produits du catalogue
  └─ écrit les fichiers JSON et RSS → branche « donnees » → GitHub Pages
```

Le site est entièrement statique : il lit les fichiers JSON produits par la collecte.
La sélection des produits et le suivi sont enregistrés **dans le navigateur** (localStorage) :
ils ne sont jamais publiés. Le bouton « Exporter le suivi » permet de les sauvegarder.

Les données collectées sont sur la branche `donnees`, réécrite à chaque collecte (un seul
commit), pour que l'historique Git du dépôt ne grossisse pas. Seuls les fichiers modifiés sont
envoyés à chaque collecte.

**Pourquoi CVE.org ?** Le NVD n'indique les produits d'une CVE qu'après l'avoir analysée,
souvent plusieurs jours après sa publication. CVE.org donne dès la publication l'éditeur et les
produits déclarés par l'éditeur lui-même : les CVE du jour sont donc déjà classées.

**Plateformes :** une faille d'un logiciel qui tourne sur un système (par exemple .NET sous
Windows Server) est rattachée aussi à ce système quand le produit du catalogue porte
`"plateforme": true` (c'est le cas des systèmes Windows et Linux).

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
- Seules les CVE des **produits du catalogue** sont résumées : le palier gratuit ne suffirait
  pas pour toutes les CVE (environ 600 par jour). Les autres affichent les textes des sources.
- Dans les listes, le badge « ✓ Résumé » ou « Sans résumé » indique si la fiche est rédigée.
  En attendant le résumé, la fiche affiche les textes des sources.
- Les descriptions ne sont pas traduites : les bulletins CERT-FR sont en français, les
  descriptions NVD restent en anglais.

La première collecte remonte l'historique sur 6 mois (bulletins CERT-FR un par un, NVD, puis
CVE.org). Cela prend quelques heures, réparties sur plusieurs collectes. Les alertes récentes
apparaissent dès la première.

### Noms de failles

La recherche trouve aussi une faille par son nom usuel :
- automatiquement quand une référence pointe vers un site dédié (ex. `nemesiis.org`) ;
- sinon grâce au fichier `site/alias.json`, à compléter à la main :
  `"NemesIIS": ["CVE-2026-142748"]`. Le nom s'affiche alors à côté du titre.

### Réglages facultatifs (*Settings → Secrets and variables → Actions → Variables*)

| Variable | Défaut | Rôle |
|---|---|---|
| `GEMINI_MODEL` | `gemini-flash-latest` | modèle Gemini utilisé |
| `GEMINI_MODEL_SECOURS` | `gemini-3.5-flash,gemini-3.6-flash,gemini-flash-lite-latest,…` | modèles essayés dans l'ordre si le précédent est surchargé ou à court de quota |
| `GEMINI_JOURS` | `0` (toutes) | âge maximal des alertes résumées |
| `RETENTION_JOURS` | `183` | durée de conservation des CVE, en jours |
| `SITE_URL` | `https://<compte>.github.io/<depot>/` | adresse du site (liens des flux RSS) |

## Ajouter un produit au catalogue

Modifier `site/catalog.json` et ajouter une entrée :

```json
{"id": "postgresql", "nom": "PostgreSQL", "editeur": "PostgreSQL", "categorie": "Serveurs et services",
 "cpe": ["cpe:2.3:a:postgresql:postgresql"], "certfr": ["PostgreSQL"], "motscles": ["\\bPostgreSQL\\b"]}
```

- `cpe` : préfixes CPE 2.3 tels qu'utilisés par le NVD (chercher le produit sur
  [nvd.nist.gov/products/cpe](https://nvd.nist.gov/products/cpe/search)).
- `certfr` : expressions cherchées dans le titre et les systèmes affectés des bulletins CERT-FR,
  et dans les produits déclarés sur CVE.org par le même éditeur.
- `motscles` : expressions cherchées dans la description NVD quand la CVE n'a pas encore de CPE.
- `mode` (facultatif) : `union` ajoute toujours les correspondances CERT-FR (distributions Linux),
  `motscles` se base seulement sur le texte (produits sans CPE propre, comme Hyper-V).
- `plateforme` (facultatif) : `true` pour un système d'exploitation, afin de retenir aussi les
  failles des logiciels qui tournent dessus.

Toutes les CVE étant collectées, un nouveau produit retrouve ses alertes des 6 derniers mois
dès la collecte suivante, sans nouveau parcours de l'historique. Les résumés en français de ses
alertes sont ensuite rédigés au fil des collectes.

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
  La comparaison avec un inventaire des versions installées est prévue plus tard.
- Une CVE encore « Non classée » n'a ni produit NVD ni fiche CVE.org exploitable : elle sera
  classée à une collecte suivante.
- Les résumés sont générés automatiquement : ils sont signalés comme tels et doivent être
  vérifiés dans les sources citées.
- Pour un dépôt public, GitHub suspend les tâches planifiées après 60 jours sans activité sur
  le dépôt : il suffit alors de les réactiver dans l'onglet *Actions*.
