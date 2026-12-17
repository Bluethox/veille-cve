/* Liste d'alertes avec filtres, recherche et pagination (pages Alertes et Produit). */
"use strict";

const Liste = (() => {
  const PERIODES = [[7, "7 derniers jours"], [30, "30 derniers jours"], [90, "90 derniers jours"], [365, "1 an"], [730, "2 ans"]];
  const TAILLES = [10, 25, 50, 100, 250, 500, 1000];
  const { echapper, el, ICONES } = V;

  function monter({ conteneur, produitFixe = null, periodeDefaut = 30 }) {
    let cat = null;
    let alertes = [];
    let base = V.repereVisite();
    const etat = lireUrl();

    function lireUrl() {
      const u = new URLSearchParams(location.search);
      const taille = Number(u.get("taille")) || V.lire(V.CLES.taille, 25);
      return {
        q: u.get("q") || "",
        periode: Number(u.get("periode")) || periodeDefaut,
        produit: u.get("produit") || "",
        sev: u.get("sev") || "",
        statut: u.get("statut") || "",
        kev: u.get("kev") === "1",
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
      if (etat.produit && !produitFixe) u.set("produit", etat.produit);
      if (etat.sev) u.set("sev", etat.sev);
      if (etat.statut) u.set("statut", etat.statut);
      if (etat.kev) u.set("kev", "1");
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
          <input type="search" name="q" placeholder="Texte, numéro de CVE, produit…" autocomplete="off">${ICONES.loupe}</label>
        <label class="champ">Période<select name="periode">${PERIODES.map(([v, t]) => `<option value="${v}">${t}</option>`).join("")}</select></label>
        <label class="champ ${produitFixe ? "cache" : ""}">Produit<select name="produit"></select></label>
        <label class="champ">Sévérité<select name="sev">
          <option value="">Toutes</option><option value="C">Critique</option>
          <option value="H">Haute et plus</option><option value="M">Moyenne et plus</option></select></label>
        <label class="champ">Suivi<select name="statut">
          <option value="">Tous</option><option value="aucun">Sans statut</option>
          <option value="a_traiter">À traiter</option><option value="patche">Patché</option>
          <option value="non_concerne">Non concerné</option></select></label>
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
      form.periode.value = String(etat.periode);
      form.sev.value = etat.sev;
      form.statut.value = etat.statut;
      form.kev.checked = etat.kev;
      form.nouveaux.checked = etat.nouveaux;
      if (cat) form.produit.value = etat.produit;
    }

    function remplirProduits() {
      const sel = V.selection();
      const opts = cat.produits.filter((p) => sel.has(p.id));
      form.produit.innerHTML = `<option value="">Tous mes produits (${opts.length})</option>` +
        opts.map((p) => `<option value="${p.id}">${echapper(p.nom)}</option>`).join("");
      if (etat.produit && !sel.has(etat.produit)) etat.produit = "";
      form.produit.value = etat.produit;
    }

    // ------------------------------------------------------------- filtrage
    function produitsActifs() {
      if (produitFixe) return new Set([produitFixe]);
      if (etat.produit) return new Set([etat.produit]);
      return V.selection();
    }
    function filtrer() {
      const prods = produitsActifs();
      const suivi = V.suivi();
      const mots = etat.q.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").split(/\s+/).filter(Boolean);
      const sevOk = { "": null, C: ["C"], H: ["C", "H"], M: ["C", "H", "M"] }[etat.sev];
      return alertes.filter((a) => {
        if (!a.p.some((p) => prods.has(p))) return false;
        if (sevOk && !sevOk.includes(a.v)) return false;
        if (etat.kev && !a.k) return false;
        if (etat.nouveaux && !(base && a.n > base)) return false;
        if (etat.statut) {
          const s = suivi[a.id] && suivi[a.id].statut;
          if (etat.statut === "aucun" ? s : s !== etat.statut) return false;
        }
        if (mots.length) {
          if (!a._txt) {
            a._txt = [a.id, a.t, ...(a.c || []), ...a.p.map((p) => (cat.parId[p] || {}).nom || p)]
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
        <div><span class="titre">${echapper(a.t)}</span>
          <div class="meta"><span class="cve">${echapper(a.id)}</span>
            ${prods.map((p) => `<span class="badge badge-produit">${echapper(p.nom)}</span>`).join("")}
            ${a.c ? `<span class="badge badge-source">CERT-FR</span>` : ""}
            ${a.r || (window.Resume && Resume.ficheLocale(a.id))
              ? `<span class="badge badge-resume" title="Résumé en français disponible">✓ Résumé</span>`
              : `<span class="badge badge-sans-resume" title="Pas encore de résumé : il sera généré à l'ouverture si une clé Gemini est enregistrée">Sans résumé</span>`}
          </div></div>
        <div class="droite"><span>${V.fmtDate(a.d)}</span>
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
      if (!produitFixe && sel.size === 0) {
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
      const kev = res.filter((a) => a.k).length;
      const nouv = base ? res.filter((a) => a.n > base).length : 0;
      const atraiter = res.filter((a) => suivi[a.id] && suivi[a.id].statut === "a_traiter").length;
      stats.innerHTML = `
        <div class="stat"><b>${V.nombre(total)}</b><span>alertes</span></div>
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
      if (t.name === "periode") { etat.periode = Number(t.value); etat.page = 1; ecrireUrl(false); charger(); return; }
      if (t.name === "produit") etat.produit = t.value;
      if (t.name === "sev") etat.sev = t.value;
      if (t.name === "statut") etat.statut = t.value;
      if (t.name === "kev") etat.kev = t.checked;
      if (t.name === "nouveaux") etat.nouveaux = t.checked;
      etat.page = 1;
      ecrireUrl(false);
      rendre();
    });
    form.querySelector("[data-reinit]").addEventListener("click", () => {
      Object.assign(etat, { q: "", periode: periodeDefaut, produit: "", sev: "", statut: "", kev: false, nouveaux: false, page: 1 });
      remplirFormulaire();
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
      charger();
    });

    async function charger() {
      zone.innerHTML = `<div class="chargement">Chargement des alertes…</div>`;
      try {
        alertes = await V.chargerAlertes(etat.periode);
        rendre();
      } catch (e) {
        zone.innerHTML = `<div class="vide"><h2>Impossible de charger les alertes</h2><p>${echapper(e.message)}</p></div>`;
      }
    }

    async function demarrer() {
      cat = await V.chargerCatalogue();
      if (!produitFixe) remplirProduits();
      remplirFormulaire();
      await charger();
    }

    return { demarrer, recharger: charger, produits: () => cat };
  }

  return { monter };
})();
