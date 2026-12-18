/* Liste d'alertes avec filtres, recherche et pagination (pages Alertes et Produit). */
"use strict";

const Liste = (() => {
  const PERIODES = [["aujourdhui", "Aujourd'hui"], ["hier", "Hier"], ["7", "7 derniers jours"], ["30", "30 derniers jours"],
    ["90", "90 derniers jours"], ["183", "6 mois"]];
  const PERIMETRES = [["toutes", "Toutes les CVE"], ["selection", "Ma sélection"], ["catalogue", "Produits du catalogue"]];
  /* Jours [du, au] (AAAA-MM-JJ, heure de Paris) couverts par une période. */
  function bornes(periode) {
    if (periode === "aujourdhui") return [V.jourParis(), null];
    if (periode === "hier") { const h = V.jourParis(-1); return [h, h]; }
    return [V.jourParis(-(Number(periode) || 30) + 1), null];
  }
  const TAILLES = [10, 25, 50, 100, 250, 500, 1000];
  const { echapper, el, ICONES } = V;

  function monter({ conteneur, produitFixe = null, periodeDefaut = "7" }) {
    periodeDefaut = String(periodeDefaut);
    let cat = null;
    let eds = { liste: [], noms: new Map() };
    let alertes = [];
    let base = V.repereVisite();
    const etat = lireUrl();

    function lireUrl() {
      const u = new URLSearchParams(location.search);
      const taille = Number(u.get("taille")) || V.lire(V.CLES.taille, 25);
      const periode = u.get("periode") || periodeDefaut;
      const perimetre = u.get("perimetre") || V.lire(V.CLES.perimetre, "toutes");
      return {
        q: u.get("q") || "",
        periode: PERIODES.some(([v]) => v === periode) ? periode : periodeDefaut,
        perimetre: PERIMETRES.some(([v]) => v === perimetre) ? perimetre : "toutes",
        categorie: u.get("categorie") || "",
        editeur: u.get("editeur") || "",
        produit: u.get("produit") || "",
        sev: u.get("sev") || "",
        statut: u.get("statut") || "",
        kev: u.get("kev") === "1",
        parc: ["vuln", "installe"].includes(u.get("parc")) ? u.get("parc") : "",
        nouveaux: u.get("nouveaux") === "1",
        page: Math.max(1, Number(u.get("page")) || 1),
        taille: TAILLES.includes(taille) ? taille : 25,
      };
    }
    function ecrireUrl(pousser) {
      const u = new URLSearchParams();
      if (produitFixe) u.set("id", produitFixe);
      if (etat.q) u.set("q", etat.q);
      if (etat.periode !== periodeDefaut) u.set("periode", etat.periode);
      if (!produitFixe) {
        if (etat.perimetre !== "toutes") u.set("perimetre", etat.perimetre);
        if (etat.categorie) u.set("categorie", etat.categorie);
        if (etat.editeur) u.set("editeur", etat.editeur);
        if (etat.produit) u.set("produit", etat.produit);
      }
      if (etat.sev) u.set("sev", etat.sev);
      if (etat.statut) u.set("statut", etat.statut);
      if (etat.kev) u.set("kev", "1");
      if (etat.parc) u.set("parc", etat.parc);
      if (etat.nouveaux) u.set("nouveaux", "1");
      if (etat.page > 1) u.set("page", etat.page);
      if (etat.taille !== 25) u.set("taille", etat.taille);
      const url = location.pathname + (u.toString() ? "?" + u : "");
      if (pousser) history.pushState(null, "", url); else history.replaceState(null, "", url);
    }

    // ----------------------------------------------------------- structure
    conteneur.innerHTML = `
      <form class="filtres" role="search" onsubmit="return false">
        <label class="champ recherche">Rechercher
          <input type="search" name="q" placeholder="Texte, CVE, produit, éditeur, nom de faille…" autocomplete="off">${ICONES.loupe}</label>
        <label class="champ">Période<select name="periode">${PERIODES.map(([v, t]) => `<option value="${v}">${t}</option>`).join("")}</select></label>
        <label class="champ ${produitFixe ? "cache" : ""}">Périmètre<select name="perimetre">${PERIMETRES.map(([v, t]) => `<option value="${v}">${t}</option>`).join("")}</select></label>
        <label class="champ ${produitFixe ? "cache" : ""}">Catégorie<select name="categorie"></select></label>
        <label class="champ ${produitFixe ? "cache" : ""}">Produit<select name="produit"></select></label>
        <label class="champ ${produitFixe ? "cache" : ""}">Éditeur<input type="search" name="editeur" list="liste-editeurs" placeholder="Tous" autocomplete="off"></label>
        <datalist id="liste-editeurs"></datalist>
        <label class="champ">Sévérité<select name="sev">
          <option value="">Toutes</option><option value="C">Critique</option>
          <option value="H">Haute et plus</option><option value="M">Moyenne et plus</option></select></label>
        <label class="champ">Suivi<select name="statut">
          <option value="">Tous</option><option value="aucun">Sans statut</option>
          <option value="a_traiter">À traiter</option><option value="patche">Patché</option>
          <option value="non_concerne">Non concerné</option></select></label>
        <label class="champ" data-filtre-parc hidden>Notre parc<select name="parc">
          <option value="">Tout</option><option value="vuln">Vulnérable sur le parc</option>
          <option value="installe">Produit installé sur le parc</option></select></label>
        <div class="filtres-ligne2">
          <label><input type="checkbox" name="kev"> Activement exploitées uniquement</label>
          <label><input type="checkbox" name="nouveaux"> Nouvelles depuis ma dernière visite</label>
          <button type="button" class="btn btn-petit" data-reinit>Réinitialiser les filtres</button>
        </div>
      </form>
      <div class="stats" aria-live="polite"></div>
      <div class="pagination" data-pos="haut"></div>
      <div class="zone-liste"><div class="chargement">Chargement des alertes…</div></div>
      <div class="pagination" data-pos="bas"></div>`;
    const form = conteneur.querySelector("form");
    const zone = conteneur.querySelector(".zone-liste");
    const stats = conteneur.querySelector(".stats");
    const pags = conteneur.querySelectorAll(".pagination");

    function remplirFormulaire() {
      form.q.value = etat.q;
      form.periode.value = etat.periode;
      form.perimetre.value = etat.perimetre;
      form.editeur.value = etat.editeur;
      if (cat) form.categorie.value = etat.categorie;
      form.sev.value = etat.sev;
      form.statut.value = etat.statut;
      form.kev.checked = etat.kev;
      form.parc.value = etat.parc;
      form.nouveaux.checked = etat.nouveaux;
      if (cat) form.produit.value = etat.produit;
    }

    function remplirCategories() {
      form.categorie.innerHTML = `<option value="">Toutes</option>` +
        cat.categories.map((c) => `<option value="${echapper(c)}">${echapper(c)}</option>`).join("") +
        `<option value="__hors">Hors catalogue</option>`;
      if (etat.categorie && etat.categorie !== "__hors" && !cat.categories.includes(etat.categorie)) etat.categorie = "";
      form.categorie.value = etat.categorie;
    }
    function remplirProduits() {
      const sel = V.selection();
      const visibles = cat.produits.filter((p) =>
        (etat.perimetre !== "selection" || sel.has(p.id)) && (!etat.categorie || p.categorie === etat.categorie));
      const groupes = cat.categories.map((c) => [c, visibles.filter((p) => p.categorie === c)]).filter(([, l]) => l.length);
      form.produit.innerHTML = `<option value="">Tous</option>` + groupes.map(([c, l]) =>
        `<optgroup label="${echapper(c)}">${l.map((p) => `<option value="${p.id}">${echapper(p.nom)}${sel.has(p.id) ? " ✓" : ""}</option>`).join("")}</optgroup>`).join("");
      form.produit.disabled = etat.categorie === "__hors";
      if (etat.produit && !visibles.some((p) => p.id === etat.produit)) etat.produit = "";
      form.produit.value = etat.produit;
    }
    function remplirEditeurs() {
      conteneur.querySelector("#liste-editeurs").innerHTML =
        eds.liste.slice(0, 3000).map(([, n, c]) => `<option value="${echapper(n)}">${V.nombre(c)} CVE</option>`).join("");
    }

    // ------------------------------------------------------------- filtrage
    /* Produits acceptés (null = pas de contrainte de produit). */
    function produitsActifs() {
      if (produitFixe) return new Set([produitFixe]);
      if (etat.produit) return new Set([etat.produit]);
      let l = null;
      if (etat.perimetre === "selection") l = cat.produits.filter((p) => V.selection().has(p.id));
      else if (etat.perimetre === "catalogue") l = cat.produits;
      if (etat.categorie && etat.categorie !== "__hors") l = (l || cat.produits).filter((p) => p.categorie === etat.categorie);
      return l ? new Set(l.map((p) => p.id)) : null;
    }
    /* Clés d'éditeur correspondant au texte saisi (nom exact de la liste, sinon morceau de nom). */
    function editeursActifs() {
      if (!etat.editeur) return null;
      const exact = eds.liste.find(([, n]) => n.toLowerCase() === etat.editeur.toLowerCase());
      if (exact) return new Set([exact[0]]);
      const t = V.cleTexte(etat.editeur);
      return new Set(eds.liste.filter(([k, n]) => k.includes(t) || V.cleTexte(n).includes(t)).map(([k]) => k));
    }
    const nomEditeur = (k) => eds.noms.get(k) || k;
    function filtrer() {
      const prods = produitsActifs();
      const hors = !produitFixe && etat.categorie === "__hors";
      const edsOk = produitFixe ? null : editeursActifs();
      const [du, au] = bornes(etat.periode);
      const suivi = V.suivi();
      const mots = etat.q.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").split(/\s+/).filter(Boolean);
      const sevOk = { "": null, C: ["C"], H: ["C", "H"], M: ["C", "H", "M"] }[etat.sev];
      return alertes.filter((a) => {
        if (a.d < du || (au && a.d > au)) return false;
        if (hors ? a.p.length : prods && !a.p.some((p) => prods.has(p))) return false;
        if (edsOk && !(a.e || []).some((k) => edsOk.has(k))) return false;
        if (sevOk && !sevOk.includes(a.v)) return false;
        if (etat.kev && !a.k) return false;
        if (etat.parc && !(etat.parc === "vuln" ? a.i === "V" : a.i)) return false;
        if (etat.nouveaux && !(base && a.n > base)) return false;
        if (etat.statut) {
          const s = suivi[a.id] && suivi[a.id].statut;
          if (etat.statut === "aucun" ? s : s !== etat.statut) return false;
        }
        if (mots.length) {
          if (!a._txt) {
            a._txt = [a.id, a.t, a.a, a.m, ...(a.c || []), ...a.p.map((p) => (cat.parId[p] || {}).nom || p),
              ...(a.e || []).map(nomEditeur)]
              .join(" ").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "");
          }
          if (!mots.every((m) => a._txt.includes(m))) return false;
        }
        return true;
      });
    }

    // -------------------------------------------------------------- rendu
    function ligne(a, suivi) {
      const s = suivi[a.id];
      const nouveau = base && a.n > base;
      const prods = a.p.map((p) => cat.parId[p]).filter(Boolean);
      return `<li><a class="alerte" href="alerte.html?id=${encodeURIComponent(a.id)}">
        ${V.badgeSeverite(a)}
        <div><span class="titre">${a.a ? `<span class="nom-faille">${echapper(a.a)}</span> ` : ""}${echapper(a.t)}</span>
          <div class="meta"><span class="cve">${echapper(a.id)}</span>
            ${prods.map((p) => `<span class="badge badge-produit">${echapper(p.nom)}</span>`).join("")}
            ${prods.length ? "" : (a.e || []).slice(0, 3).map((k) => `<span class="badge badge-editeur">${echapper(nomEditeur(k))}</span>`).join("")}
            ${!prods.length && !(a.e || []).length ? `<span class="badge badge-editeur" title="Éditeur pas encore connu">Non classée</span>` : ""}
            ${a.c ? `<span class="badge badge-source">CERT-FR</span>` : ""}
            ${a.r
              ? `<span class="badge badge-resume" title="Résumé en français disponible">✓ Résumé</span>`
              : `<span class="badge badge-sans-resume" title="Pas encore de résumé : il sera ajouté lors d'une prochaine collecte">Sans résumé</span>`}
          </div></div>
        <div class="droite"><span>${V.fmtDate(a.d)}</span>
          ${V.badgeParc(a)}
          ${a.k ? `<span class="badge badge-kev" title="Présente dans le catalogue CISA KEV">Exploitée</span>` : ""}
          ${nouveau ? `<span class="badge badge-nouveau">Nouveau</span>` : ""}
          ${s && s.statut ? `<span class="statut statut-${s.statut}">${V.STATUTS[s.statut]}</span>` : ""}
        </div></a></li>`;
    }

    function boutonsPages(page, nb) {
      const nums = new Set([1, nb, page - 2, page - 1, page, page + 1, page + 2]);
      const liste = [...nums].filter((n) => n >= 1 && n <= nb).sort((a, b) => a - b);
      let html = `<button type="button" class="btn" data-page="1" ${page === 1 ? "disabled" : ""} title="Première page" aria-label="Première page">«</button>
        <button type="button" class="btn" data-page="${page - 1}" ${page === 1 ? "disabled" : ""} aria-label="Page précédente">‹ Préc.</button>`;
      let prec = 0;
      for (const n of liste) {
        if (n - prec > 1) html += `<span class="ellipse">…</span>`;
        html += `<button type="button" class="btn" data-page="${n}" ${n === page ? 'aria-current="page"' : ""}>${n}</button>`;
        prec = n;
      }
      html += `<button type="button" class="btn" data-page="${page + 1}" ${page === nb ? "disabled" : ""} aria-label="Page suivante">Suiv. ›</button>
        <button type="button" class="btn" data-page="${nb}" ${page === nb ? "disabled" : ""} title="Dernière page" aria-label="Dernière page">»</button>`;
      return html;
    }

    function rendre() {
      const sel = V.selection();
      if (!produitFixe && etat.perimetre === "selection" && sel.size === 0) {
        stats.innerHTML = "";
        pags.forEach((p) => (p.innerHTML = ""));
        zone.innerHTML = `<div class="vide"><h2>Aucun produit sélectionné</h2>
          <p>Choisissez les systèmes et logiciels à surveiller pour voir leurs alertes.</p>
          <a class="btn btn-principal" href="selection.html">Choisir mes produits</a></div>`;
        return;
      }
      const res = filtrer();
      const total = res.length;
      const nb = Math.max(1, Math.ceil(total / etat.taille));
      if (etat.page > nb) etat.page = nb;
      const debut = (etat.page - 1) * etat.taille;
      const page = res.slice(debut, debut + etat.taille);
      const suivi = V.suivi();

      const crit = res.filter((a) => a.v === "C").length;
      const prodsCat = res.filter((a) => a.p.length).length;
      const kev = res.filter((a) => a.k).length;
      const nouv = base ? res.filter((a) => a.n > base).length : 0;
      const atraiter = res.filter((a) => suivi[a.id] && suivi[a.id].statut === "a_traiter").length;
      stats.innerHTML = `
        <div class="stat"><b>${V.nombre(total)}</b><span>alertes</span></div>
        ${produitFixe ? "" : `<div class="stat"><b>${V.nombre(prodsCat)}</b><span>sur des produits du catalogue</span></div>`}
        <div class="stat"><b>${V.nombre(crit)}</b><span>critiques</span></div>
        <div class="stat"><b>${V.nombre(kev)}</b><span>activement exploitées</span></div>
        <div class="stat"><b>${V.nombre(nouv)}</b><span>nouvelles depuis ma visite</span></div>
        <div class="stat"><b>${V.nombre(atraiter)}</b><span>à traiter</span></div>`;

      if (!total) {
        zone.innerHTML = `<div class="vide"><h2>Aucune alerte</h2><p>Aucune alerte ne correspond à ces critères sur la période choisie.</p></div>`;
      } else {
        zone.innerHTML = `<ul class="liste">${page.map((a) => ligne(a, suivi)).join("")}</ul>`;
      }
      const infos = total
        ? `Alertes <b>${V.nombre(debut + 1)}</b> à <b>${V.nombre(debut + page.length)}</b> sur <b>${V.nombre(total)}</b>`
        : "Aucune alerte";
      pags.forEach((p) => {
        p.innerHTML = `<span>${infos}</span>
          ${nb > 1 ? `<nav class="pages" aria-label="Pagination">${boutonsPages(etat.page, nb)}</nav>` : ""}
          <span class="taille"><label for="taille-${p.dataset.pos}">Par page</label>
            <select id="taille-${p.dataset.pos}" data-taille>${TAILLES.map((t) => `<option value="${t}" ${t === etat.taille ? "selected" : ""}>${t}</option>`).join("")}</select></span>
          ${nb > 1 ? `<form class="aller" data-aller><label for="aller-${p.dataset.pos}">Page</label>
            <input id="aller-${p.dataset.pos}" type="number" min="1" max="${nb}" value="${etat.page}" inputmode="numeric">
            <span>/ ${V.nombre(nb)}</span><button class="btn btn-petit" type="submit">Aller</button></form>` : ""}`;
      });
    }

    function allerPage(n) {
      const nb = Math.max(1, Math.ceil(filtrer().length / etat.taille));
      n = Math.min(nb, Math.max(1, Math.round(n) || 1));
      if (n === etat.page) return;
      etat.page = n;
      ecrireUrl(true);
      rendre();
      conteneur.querySelector(".stats").scrollIntoView({ block: "start", behavior: "smooth" });
    }

    // ---------------------------------------------------------- événements
    let minuterie;
    form.addEventListener("input", (e) => {
      const t = e.target;
      if (t.name === "q") {
        clearTimeout(minuterie);
        minuterie = setTimeout(() => { etat.q = t.value.trim(); etat.page = 1; ecrireUrl(false); rendre(); }, 180);
        return;
      }
      if (t.name === "editeur") {
        clearTimeout(minuterie);
        minuterie = setTimeout(() => { etat.editeur = t.value.trim(); etat.page = 1; ecrireUrl(false); rendre(); }, 250);
        return;
      }
      if (t.name === "periode") { etat.periode = t.value; etat.page = 1; ecrireUrl(false); charger(); return; }
      if (t.name === "perimetre") { etat.perimetre = t.value; V.ecrire(V.CLES.perimetre, t.value); remplirProduits(); }
      if (t.name === "categorie") { etat.categorie = t.value; remplirProduits(); }
      if (t.name === "produit") etat.produit = t.value;
      if (t.name === "sev") etat.sev = t.value;
      if (t.name === "statut") etat.statut = t.value;
      if (t.name === "kev") etat.kev = t.checked;
      if (t.name === "parc") etat.parc = t.value;
      if (t.name === "nouveaux") etat.nouveaux = t.checked;
      etat.page = 1;
      ecrireUrl(false);
      rendre();
    });
    form.querySelector("[data-reinit]").addEventListener("click", () => {
      Object.assign(etat, { q: "", periode: periodeDefaut, categorie: "", editeur: "", produit: "", sev: "", statut: "", kev: false, parc: "", nouveaux: false, page: 1 });
      remplirFormulaire();
      if (cat) remplirProduits();
      ecrireUrl(false);
      charger();
    });
    conteneur.addEventListener("click", (e) => {
      const b = e.target.closest("[data-page]");
      if (b && !b.disabled) allerPage(Number(b.dataset.page));
    });
    conteneur.addEventListener("change", (e) => {
      if (e.target.matches("[data-taille]")) {
        const premier = (etat.page - 1) * etat.taille;
        etat.taille = Number(e.target.value);
        V.ecrire(V.CLES.taille, etat.taille);
        etat.page = Math.floor(premier / etat.taille) + 1; // reste sur la même alerte
        ecrireUrl(false);
        rendre();
      }
    });
    conteneur.addEventListener("submit", (e) => {
      if (e.target.matches("[data-aller]")) {
        e.preventDefault();
        allerPage(Number(e.target.querySelector("input").value));
      }
    });
    window.addEventListener("popstate", () => {
      Object.assign(etat, lireUrl());
      remplirFormulaire();
      if (cat && !produitFixe) remplirProduits();
      charger();
    });

    async function charger() {
      zone.innerHTML = `<div class="chargement">Chargement des alertes…</div>`;
      try {
        alertes = await V.chargerAlertes(bornes(etat.periode)[0]);
        rendre();
      } catch (e) {
        zone.innerHTML = `<div class="vide"><h2>Impossible de charger les alertes</h2><p>${echapper(e.message)}</p></div>`;
      }
    }

    async function demarrer() {
      [cat, eds] = await Promise.all([V.chargerCatalogue(), produitFixe ? eds : V.chargerEditeurs()]);
      try {
        const idx = await V.chargerIndex();
        if (idx.inventaire) form.querySelector("[data-filtre-parc]").hidden = false;
        else etat.parc = "";
      } catch (e) { /* index indisponible : pas de filtre parc */ }
      if (!produitFixe) { remplirCategories(); remplirProduits(); remplirEditeurs(); }
      remplirFormulaire();
      await charger();
    }

    return { demarrer, recharger: charger, produits: () => cat };
  }

  return { monter };
})();
