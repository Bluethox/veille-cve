/* Fonctions partagées par toutes les pages. */
"use strict";

const V = (() => {
  const CLES = {
    selection: "veille.selection",
    suivi: "veille.suivi",
    taille: "veille.taille",
    visite: "veille.derniere_visite",
  };

  // ---------------------------------------------------------------- stockage
  function lire(cle, defaut) {
    try {
      const v = localStorage.getItem(cle);
      return v === null ? defaut : JSON.parse(v);
    } catch (e) { return defaut; }
  }
  function ecrire(cle, v) {
    try { localStorage.setItem(cle, JSON.stringify(v)); } catch (e) { /* stockage plein ou désactivé */ }
  }
  const selection = () => new Set(lire(CLES.selection, []));
  const definirSelection = (ids) => ecrire(CLES.selection, [...ids]);
  const suivi = () => lire(CLES.suivi, {});
  function statutDe(id) { return suivi()[id] || null; }
  function definirStatut(id, statut, commentaire) {
    const s = suivi();
    if (!statut && !commentaire) delete s[id];
    else s[id] = { statut: statut || "", commentaire: commentaire || "", maj: new Date().toISOString() };
    ecrire(CLES.suivi, s);
  }

  /* Repère « nouveau » : on garde, pour toute la session de navigation, la date
     de la visite précédente ; les alertes vues par la veille après cette date
     sont marquées comme nouvelles. */
  function repereVisite() {
    let base = sessionStorage.getItem("veille.base_visite");
    if (base === null) {
      base = lire(CLES.visite, "");
      sessionStorage.setItem("veille.base_visite", base);
    }
    ecrire(CLES.visite, new Date().toISOString().slice(0, 16));
    return base;
  }

  // -------------------------------------------------------------- libellés
  const STATUTS = { a_traiter: "À traiter", patche: "Patché", non_concerne: "Non concerné" };
  const SEVERITES = { C: "Critique", H: "Haute", M: "Moyenne", F: "Faible", X: "Non noté" };
  const SEV_NVD = { CRITICAL: "C", HIGH: "H", MEDIUM: "M", LOW: "F" };
  const fmtDate = (s) => {
    if (!s) return "";
    const d = new Date(s.length <= 10 ? s + "T12:00:00Z" : s);
    return isNaN(d) ? s : d.toLocaleDateString("fr-FR", { day: "numeric", month: "short", year: "numeric" });
  };
  const fmtDateHeure = (s) => {
    const d = new Date(s);
    return isNaN(d) ? s : d.toLocaleString("fr-FR", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
  };
  const nombre = (n) => Number(n || 0).toLocaleString("fr-FR");
  function echapper(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }
  function el(html) {
    const t = document.createElement("template");
    t.innerHTML = html.trim();
    return t.content.firstElementChild;
  }
  function toast(msg) {
    const t = el(`<div class="toast" role="status">${echapper(msg)}</div>`);
    document.body.append(t);
    setTimeout(() => t.remove(), 2600);
  }

  // ---------------------------------------------------------------- icônes
  const ICONES = {
    bouclier: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
    actualiser: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/></svg>',
    loupe: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
    rss: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 11a9 9 0 0 1 9 9"/><path d="M4 4a16 16 0 0 1 16 16"/><circle cx="5" cy="19" r="1"/></svg>',
    liste: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>',
    info: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true" style="flex:none;margin-top:2px"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/></svg>',
  };

  // -------------------------------------------------------------- données
  let jeton = sessionStorage.getItem("veille.jeton") || String(Date.now());
  sessionStorage.setItem("veille.jeton", jeton);
  let index = null;
  let catalogue = null;
  const moisCache = new Map();

  async function json(url) {
    const r = await fetch(url, { cache: "no-cache" });
    if (!r.ok) throw new Error(`${r.status} ${url}`);
    return r.json();
  }
  async function chargerIndex(forcer) {
    if (forcer) {
      jeton = String(Date.now());
      sessionStorage.setItem("veille.jeton", jeton);
      moisCache.clear();
    }
    if (!index || forcer) {
      try {
        index = await json(`data/index.json?t=${jeton}`);
      } catch (e) {
        index = { maj: null, total: 0, mois: [], produits: {}, absent: true };
      }
    }
    return index;
  }
  async function chargerCatalogue() {
    if (!catalogue) {
      catalogue = await json(`catalog.json?t=${jeton}`);
      catalogue.parId = Object.fromEntries(catalogue.produits.map((p) => [p.id, p]));
    }
    return catalogue;
  }
  /* Charge les listes mensuelles nécessaires pour couvrir `jours` jours. */
  async function chargerAlertes(jours) {
    const idx = await chargerIndex();
    const limite = new Date(Date.now() - jours * 86400000).toISOString().slice(0, 10);
    const mois = idx.mois.filter((m) => m.m >= limite.slice(0, 7));
    const v = encodeURIComponent(idx.maj || jeton);
    const listes = await Promise.all(mois.map(async (m) => {
      const cle = m.m + "|" + v;
      if (!moisCache.has(cle)) moisCache.set(cle, json(`data/mois/${m.m}.json?v=${v}`).catch(() => []));
      return moisCache.get(cle);
    }));
    return listes.flat().filter((a) => a.d >= limite);
  }
  const cheminCve = (id) => {
    const p = id.split("-");
    return `data/cve/${p.length >= 3 ? p[1] : "autres"}/${id}.json`;
  };
  async function chargerFiche(id) {
    const v = encodeURIComponent((await chargerIndex()).maj || jeton);
    return json(`${cheminCve(id)}?v=${v}`);
  }
  async function chargerBulletin(ref) {
    const v = encodeURIComponent((await chargerIndex()).maj || jeton);
    return json(`data/certfr/${ref}.json?v=${v}`);
  }

  // ---------------------------------------------------------------- thèmes
  /* [id, nom, [fond, surface, accent]] ; les couleurs servent aux pastilles. */
  const THEMES = {
    "Automatique": [["auto", "Système", ["#f6f7f9", "#111418", "#1f5fbf"]]],
    "Clairs": [
      ["clair", "Clair", ["#f6f7f9", "#ffffff", "#1f5fbf"]],
      ["ciel", "Ciel", ["#f0f7fc", "#ffffff", "#0b7bbd"]],
      ["menthe", "Menthe", ["#f1f8f5", "#ffffff", "#0f7a5c"]],
      ["lavande", "Lavande", ["#f6f3fc", "#ffffff", "#6b3fc4"]],
      ["rose", "Rose", ["#fcf4f7", "#ffffff", "#c0306b"]],
      ["sable", "Sable", ["#faf6ef", "#fffdf9", "#a4561a"]],
      ["peche", "Pêche", ["#fdf4ee", "#ffffff", "#d4572a"]],
      ["corail", "Corail", ["#fff4f2", "#ffffff", "#e04f3c"]],
      ["citron", "Citron", ["#fbfaea", "#ffffff", "#8a7a00"]],
      ["glacier", "Glacier", ["#eef8f9", "#ffffff", "#0a8a9c"]],
      ["papier", "Papier", ["#f4efe4", "#fbf8f1", "#6b5a2e"]],
      ["contraste", "Contraste", ["#ffffff", "#000000", "#0040c0"]],
    ],
    "Sombres": [
      ["sombre", "Sombre", ["#111418", "#1a1f25", "#7aa7f0"]],
      ["ocean", "Océan", ["#0b1622", "#112233", "#4fc3f7"]],
      ["foret", "Forêt", ["#0f1712", "#16211a", "#6fcf8f"]],
      ["aubergine", "Aubergine", ["#16111d", "#1f1829", "#c09bf5"]],
      ["braise", "Braise", ["#1a1210", "#241916", "#ff8f5a"]],
      ["ardoise", "Ardoise", ["#16181b", "#1f2226", "#b8c0cc"]],
      ["nuit", "Nuit", ["#0d1024", "#151a35", "#8c9cff"]],
      ["minuit", "Minuit", ["#08111f", "#0f1b2e", "#5aa2ff"]],
      ["emeraude", "Émeraude", ["#0a1714", "#10221d", "#2fd3a0"]],
      ["cerise", "Cerise", ["#1a0d12", "#25131a", "#ff6b8e"]],
      ["cafe", "Café", ["#17120e", "#211a14", "#d9a066"]],
      ["neon", "Néon", ["#120a1c", "#1b1029", "#ff4fd8"]],
      ["terminal", "Terminal", ["#050806", "#0c120e", "#39ff6e"]],
    ],
  };
  const themeActuel = () => localStorage.getItem("veille.theme") || "auto";
  function appliquerTheme(id) {
    try { localStorage.setItem("veille.theme", id); } catch (e) { /* stockage indisponible */ }
    document.documentElement.dataset.theme = id;
  }
  function selecteurTheme() {
    const rond = ([f, s, a]) => `background:conic-gradient(${a} 0 50%, ${s} 50% 75%, ${f} 75% 100%)`;
    const pastille = el(`<button type="button" class="theme-pastille" aria-haspopup="dialog" aria-expanded="false"
      title="Changer le thème de l'interface" aria-label="Changer le thème de l'interface"></button>`);
    const panneau = el(`<div class="theme-panneau cache" role="dialog" aria-label="Thèmes de l'interface">
      <h2>Thème de l'interface <button type="button" class="btn btn-petit" data-fermer aria-label="Fermer">✕</button></h2>
      ${Object.entries(THEMES).map(([groupe, liste]) => `<h3>${groupe}</h3><div class="theme-grille" role="radiogroup" aria-label="${groupe}">
        ${liste.map(([id, nom, c]) => `<button type="button" class="theme-choix" role="radio" data-theme-id="${id}" aria-checked="false">
          <span class="rond" style="${rond(c)}"></span>${nom}</button>`).join("")}</div>`).join("")}
    </div>`);
    const majCoche = () => panneau.querySelectorAll("[data-theme-id]").forEach((b) =>
      b.setAttribute("aria-checked", String(b.dataset.themeId === themeActuel())));
    const ouvrir = (oui) => {
      panneau.classList.toggle("cache", !oui);
      pastille.setAttribute("aria-expanded", String(oui));
      if (oui) { majCoche(); panneau.querySelector('[aria-checked="true"]')?.focus(); }
    };
    pastille.addEventListener("click", () => ouvrir(panneau.classList.contains("cache")));
    panneau.addEventListener("click", (e) => {
      const b = e.target.closest("[data-theme-id]");
      if (b) { appliquerTheme(b.dataset.themeId); majCoche(); }
      if (e.target.closest("[data-fermer]")) { ouvrir(false); pastille.focus(); }
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !panneau.classList.contains("cache")) { ouvrir(false); pastille.focus(); }
    });
    document.addEventListener("click", (e) => {
      if (!panneau.classList.contains("cache") && !panneau.contains(e.target) && e.target !== pastille) ouvrir(false);
    });
    document.body.append(panneau, pastille);
  }

  // -------------------------------------------------------------- en-tête
  function entete(page) {
    const liens = [["index", "index.html", "Alertes"], ["selection", "selection.html", "Sélection des produits"]];
    const h = el(`<header class="entete"><div class="entete-int">
      <a class="marque" href="index.html">${ICONES.bouclier}<span>Veille CVE</span></a>
      <nav class="nav" aria-label="Navigation principale">${liens.map(([id, href, txt]) =>
        `<a href="${href}"${id === page ? ' aria-current="page"' : ""}>${txt}</a>`).join("")}</nav>
      <div class="entete-droite">
        <span class="maj" id="maj-donnees"></span>
        <button class="btn" id="btn-actualiser" type="button" title="Recharger les dernières données">${ICONES.actualiser}<span>Actualiser</span></button>
      </div></div></header>`);
    document.body.prepend(h);
    const pied = el(`<footer class="pied">
      <span>Sources : <a href="https://cert.cyber.gouv.fr/" rel="noopener">CERT-FR (ANSSI)</a>,
      <a href="https://nvd.nist.gov/" rel="noopener">NVD (NIST)</a>,
      <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" rel="noopener">CISA KEV</a>.
      Données mises à jour toutes les heures.</span>
      <span><a href="data/rss/global.xml">${ICONES.rss} Flux RSS global</a></span></footer>`);
    document.body.append(pied);
    selecteurTheme();
    return h;
  }
  function afficherMaj(idx) {
    const s = document.getElementById("maj-donnees");
    if (!s) return;
    s.textContent = idx && idx.maj ? `Données du ${fmtDateHeure(idx.maj)}` : "Pas encore de données";
    s.title = idx && idx.maj ? `Dernière collecte : ${new Date(idx.maj).toLocaleString("fr-FR")}` : "";
  }
  /* Branche le bouton Actualiser : recharge index et listes, puis appelle `apres`. */
  function brancherActualiser(apres) {
    const b = document.getElementById("btn-actualiser");
    b.addEventListener("click", async () => {
      b.disabled = true;
      b.classList.add("tourne");
      const avant = index && index.maj;
      try {
        const idx = await chargerIndex(true);
        afficherMaj(idx);
        await apres(idx);
        toast(idx.maj && idx.maj !== avant ? "Nouvelles données chargées" : "Les données sont déjà à jour (collecte toutes les heures)");
      } catch (e) {
        toast("Échec de l'actualisation : " + e.message);
      } finally {
        b.disabled = false;
        b.classList.remove("tourne");
      }
    });
  }
  function bandeauEtat(idx, conteneur) {
    if (!conteneur) return;
    conteneur.innerHTML = "";
    if (idx.absent) {
      conteneur.append(el(`<div class="info-site">Aucune donnée pour l'instant : la première collecte n'a pas encore eu lieu.
        Elle démarre automatiquement dans l'heure qui suit la mise en ligne.</div>`));
      return;
    }
    const h = idx.historique || {};
    if (h.certfr === false || h.nvd === false) {
      conteneur.append(el(`<div class="info-site">Chargement de l'historique en cours : les alertes plus anciennes
        apparaissent au fil des collectes (les nouvelles alertes sont déjà à jour).</div>`));
    }
    if (idx.erreurs && idx.erreurs.length) {
      conteneur.append(el(`<div class="alerte-site"><b>Dernière collecte incomplète :</b> ${idx.erreurs.map(echapper).join(" · ")}</div>`));
    }
  }

  function badgeSeverite(a) {
    const code = a.v || "X";
    const score = a.s != null ? Number(a.s).toFixed(1) : "—";
    return `<span class="sev sev-${code}" title="Score CVSS ${score}">${score}<small>${SEVERITES[code]}</small></span>`;
  }

  /* Export / import du suivi et de la sélection (fichier JSON). */
  function exporter() {
    const donnees = { format: "veille-cve", version: 1, exporte_le: new Date().toISOString(),
      selection: [...selection()], suivi: suivi() };
    const blob = new Blob([JSON.stringify(donnees, null, 1)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `veille-cve-suivi-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  }
  function importer(fichier) {
    return fichier.text().then((t) => {
      const d = JSON.parse(t);
      if (d.format !== "veille-cve") throw new Error("ce fichier ne vient pas de la veille CVE");
      if (Array.isArray(d.selection)) definirSelection(d.selection);
      if (d.suivi && typeof d.suivi === "object") {
        const s = suivi();
        for (const [id, v] of Object.entries(d.suivi)) {
          if (!s[id] || (v.maj || "") > (s[id].maj || "")) s[id] = v;
        }
        ecrire(CLES.suivi, s);
      }
      return d;
    });
  }

  return { CLES, lire, ecrire, selection, definirSelection, suivi, statutDe, definirStatut, repereVisite,
    STATUTS, SEVERITES, SEV_NVD, fmtDate, fmtDateHeure, nombre, echapper, el, toast, ICONES,
    chargerIndex, chargerCatalogue, chargerAlertes, chargerFiche, chargerBulletin,
    entete, afficherMaj, brancherActualiser, bandeauEtat, badgeSeverite, exporter, importer };
})();
