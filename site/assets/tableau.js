/* Tableau de bord : blocs configurables, déplaçables et redimensionnables. */
"use strict";

const Tableau = (() => {
  const { echapper: e, el } = V;
  const COLONNES = 12;
  const TYPES = {
    compteur: "Compteur",
    liste: "Liste des dernières alertes",
    severite: "Répartition par sévérité",
    kev: "Failles activement exploitées",
  };
  const PERIODES = { jour: "Aujourd'hui", semaine: "Cette semaine", mois: "Ce mois-ci" };
  const PERIMETRES = { selection: "Ma sélection", catalogue: "Produits du catalogue", toutes: "Toutes les CVE" };
  const SEV_MIN = { "": "Toutes", C: "Critique", H: "Haute et plus", M: "Moyenne et plus" };
  const SEV_OK = { "": null, C: ["C"], H: ["C", "H"], M: ["C", "H", "M"] };
  const ORDRE_SEV = ["C", "H", "M", "F", "X"];

  const filtreDefaut = () => ({ perimetre: "selection", categories: [], produits: [], editeurs: "", sev: "", periode: "jour", masquerTraitees: false });
  const DEFAUT = () => ({
    version: 1,
    blocs: [
      { type: "compteur", titre: "Nouvelles CVE aujourd'hui", w: 3, h: 2, filtre: { ...filtreDefaut(), periode: "jour" } },
      { type: "compteur", titre: "Critiques cette semaine", w: 3, h: 2, filtre: { ...filtreDefaut(), periode: "semaine", sev: "C" } },
      { type: "compteur", titre: "À traiter cette semaine", w: 3, h: 2, filtre: { ...filtreDefaut(), periode: "semaine", masquerTraitees: true } },
      { type: "compteur", titre: "Exploitées ce mois-ci", w: 3, h: 2, filtre: { ...filtreDefaut(), periode: "mois", perimetre: "toutes", kevSeul: true } },
      { type: "liste", titre: "Nouvelles alertes à traiter", w: 8, h: 6, max: 30, filtre: { ...filtreDefaut(), periode: "semaine", masquerTraitees: true } },
      { type: "severite", titre: "Sévérité ce mois-ci", w: 4, h: 3, filtre: { ...filtreDefaut(), periode: "mois" } },
      { type: "kev", titre: "Exploitées activement", w: 4, h: 3, max: 10, filtre: { ...filtreDefaut(), periode: "mois", perimetre: "toutes" } },
    ].map((b, i) => ({ id: "b" + (i + 1), ...b })),
  });

  let config, cat, eds, alertes = [], edition = false, idx;
  const grille = () => document.getElementById("grille");

  // ------------------------------------------------------------ configuration
  function lireConfig() {
    const c = V.lire(V.CLES.tableau, null);
    return c && Array.isArray(c.blocs) ? c : DEFAUT();
  }
  const sauver = () => V.ecrire(V.CLES.tableau, config);
  const nouvelId = () => "b" + Date.now().toString(36) + Math.random().toString(36).slice(2, 5);

  // ------------------------------------------------------------------ données
  function debut(periode) {
    return periode === "jour" ? V.jourParis() : periode === "semaine" ? V.debutSemaine() : V.debutMois();
  }
  async function chargerDonnees() {
    const limite = [V.debutMois(), V.debutSemaine()].sort()[0];
    alertes = await V.chargerAlertes(limite);
  }
  function editeursDe(texte) {
    const noms = texte.split(",").map((x) => x.trim()).filter(Boolean);
    if (!noms.length) return null;
    const cles = new Set();
    for (const n of noms) {
      const t = V.cleTexte(n);
      for (const [k, nom] of eds.liste) if (k === t || V.cleTexte(nom) === t || (t.length > 3 && k.includes(t))) cles.add(k);
    }
    return cles;
  }
  function filtrer(f) {
    const du = debut(f.periode || "jour");
    const sel = V.selection();
    let prods = null;
    if (f.produits && f.produits.length) prods = new Set(f.produits);
    else {
      let l = null;
      if (f.perimetre === "selection") l = cat.produits.filter((p) => sel.has(p.id));
      else if (f.perimetre === "catalogue") l = cat.produits;
      if (f.categories && f.categories.length) l = (l || cat.produits).filter((p) => f.categories.includes(p.categorie));
      if (l) prods = new Set(l.map((p) => p.id));
    }
    const edsOk = editeursDe(f.editeurs || "");
    const sevOk = SEV_OK[f.sev || ""];
    const suivi = V.suivi();
    return alertes.filter((a) => {
      if (a.d < du) return false;
      if (prods && !a.p.some((p) => prods.has(p))) return false;
      if (edsOk && !(a.e || []).some((k) => edsOk.has(k))) return false;
      if (sevOk && !sevOk.includes(a.v)) return false;
      if (f.kevSeul && !a.k) return false;
      if (f.parcVuln && a.i !== "V") return false;
      if (f.masquerTraitees) {
        const s = suivi[a.id] && suivi[a.id].statut;
        if (s === "patche" || s === "non_concerne") return false;
      }
      return true;
    });
  }
  /* Lien vers la page Alertes avec des filtres proches de ceux du bloc. */
  function lienListe(f) {
    const u = new URLSearchParams();
    u.set("periode", { jour: "aujourdhui", semaine: "7", mois: "30" }[f.periode] || "7");
    if (f.perimetre && f.perimetre !== "toutes") u.set("perimetre", f.perimetre);
    if (f.produits && f.produits.length === 1) u.set("produit", f.produits[0]);
    else if (f.categories && f.categories.length === 1) u.set("categorie", f.categories[0]);
    if (f.editeurs && !f.editeurs.includes(",")) u.set("editeur", f.editeurs.trim());
    if (f.sev) u.set("sev", f.sev);
    if (f.kevSeul) u.set("kev", "1");
    if (f.parcVuln) u.set("parc", "vuln");
    return "index.html?" + u;
  }

  // -------------------------------------------------------------------- rendu
  function resumeFiltre(f) {
    const morceaux = [PERIODES[f.periode] || ""];
    if (f.produits && f.produits.length) morceaux.push(f.produits.length === 1 ? (cat.parId[f.produits[0]] || {}).nom : `${f.produits.length} produits`);
    else {
      morceaux.push(PERIMETRES[f.perimetre] || "");
      if (f.categories && f.categories.length) morceaux.push(f.categories.join(", "));
    }
    if (f.editeurs) morceaux.push(f.editeurs);
    if (f.sev) morceaux.push(SEV_MIN[f.sev].toLowerCase());
    return morceaux.filter(Boolean).join(" · ");
  }
  function ligneAlerte(a) {
    const prods = a.p.map((p) => cat.parId[p]).filter(Boolean);
    const qui = prods.length ? prods.map((p) => p.nom).join(", ") : (a.e || []).map((k) => eds.noms.get(k) || k).join(", ");
    const s = V.statutDe(a.id);
    return `<li><a href="alerte.html?id=${encodeURIComponent(a.id)}">${V.badgeSeverite(a)}
      <span class="tb-texte"><span class="tb-titre">${a.a ? `<span class="nom-faille">${e(a.a)}</span> ` : ""}${e(a.t)}</span>
      <span class="tb-meta"><span class="cve">${e(a.id)}</span> · ${e(qui || "Non classée")} · ${V.fmtDate(a.d)}
      ${a.k ? ` <span class="badge badge-kev">Exploitée</span>` : ""}
      ${a.i === "V" ? ` ${V.badgeParc(a)}` : ""}
      ${s && s.statut ? ` <span class="statut statut-${s.statut}">${V.STATUTS[s.statut]}</span>` : ""}</span></span></a></li>`;
  }
  function corps(b) {
    const f = b.filtre || filtreDefaut();
    const res = filtrer(f);
    if (b.type === "compteur") {
      const crit = res.filter((a) => a.v === "C").length;
      const kev = res.filter((a) => a.k).length;
      return `<a class="tb-compteur" href="${e(lienListe(f))}"><b>${V.nombre(res.length)}</b>
        <span>${res.length > 1 ? "alertes" : "alerte"}${f.sev === "C" ? "" : ` · ${V.nombre(crit)} critique${crit > 1 ? "s" : ""}`}${kev && !f.kevSeul ? ` · ${V.nombre(kev)} exploitée${kev > 1 ? "s" : ""}` : ""}</span></a>`;
    }
    if (b.type === "severite") {
      const n = Object.fromEntries(ORDRE_SEV.map((c) => [c, 0]));
      for (const a of res) n[a.v || "X"]++;
      const max = Math.max(1, ...Object.values(n));
      return `<div class="tb-barres">${ORDRE_SEV.map((c) => `<div class="tb-barre"><span>${V.SEVERITES[c]}</span>
        <span class="tb-piste"><span class="tb-plein sev-${c}" style="width:${(n[c] / max) * 100}%"></span></span><b>${V.nombre(n[c])}</b></div>`).join("")}
        <div class="tb-total">${V.nombre(res.length)} alertes</div></div>`;
    }
    const liste = (b.type === "kev" ? res.filter((a) => a.k) : res)
      .sort((x, y) => (y.d.localeCompare(x.d)) || ((y.s || 0) - (x.s || 0)))
      .slice(0, b.max || 20);
    if (!liste.length) return `<div class="tb-vide">Aucune alerte ✓</div>`;
    return `<ul class="tb-liste">${liste.map(ligneAlerte).join("")}</ul>`;
  }
  function bloc(b) {
    return `<section class="bloc-tableau" data-id="${e(b.id)}" style="grid-column:span ${b.w};grid-row:span ${b.h}">
      <header ${edition ? 'draggable="true" title="Glisser pour déplacer"' : ""}><div><h2>${e(b.titre || TYPES[b.type])}</h2><span class="tb-filtre">${e(resumeFiltre(b.filtre || {}))}</span></div>
        <div class="tb-actions">
          <button type="button" class="btn btn-petit" data-regler title="Régler ce bloc" aria-label="Régler ce bloc">⚙</button>
          <button type="button" class="btn btn-petit" data-supprimer title="Supprimer ce bloc" aria-label="Supprimer ce bloc">✕</button>
        </div></header>
      <div class="tb-corps">${corps(b)}</div>
      <span class="tb-poignee" title="Redimensionner" aria-hidden="true"></span>
    </section>`;
  }
  function rendre() {
    const g = grille();
    g.classList.toggle("edition", edition);
    g.innerHTML = config.blocs.length ? config.blocs.map(bloc).join("")
      : `<div class="vide" style="grid-column:1/-1"><h2>Tableau vide</h2><p>Ajoutez un bloc avec « Modifier le tableau ».</p></div>`;
    const h = document.getElementById("kiosque-maj");
    if (h) h.textContent = idx && idx.maj ? `Données du ${V.fmtDateHeure(idx.maj)}` : "";
  }

  // ---------------------------------------------------------- édition des blocs
  function dialogue(b) {
    const neuf = !b;
    b = b ? JSON.parse(JSON.stringify(b)) : { id: nouvelId(), type: "liste", titre: "", w: 6, h: 4, max: 20, filtre: filtreDefaut() };
    const f = b.filtre;
    const sel = V.selection();
    const groupes = cat.categories.map((c) => [c, cat.produits.filter((p) => p.categorie === c)]).filter(([, l]) => l.length);
    const d = el(`<dialog class="tb-dialogue"><form method="dialog">
      <h2>${neuf ? "Ajouter un bloc" : "Régler le bloc"}</h2>
      <div class="tb-champs">
        <label class="champ">Titre<input name="titre" value="${e(b.titre)}" placeholder="${e(TYPES[b.type])}"></label>
        <label class="champ">Type<select name="type">${Object.entries(TYPES).map(([k, t]) => `<option value="${k}" ${k === b.type ? "selected" : ""}>${t}</option>`).join("")}</select></label>
        <label class="champ">Période<select name="periode">${Object.entries(PERIODES).map(([k, t]) => `<option value="${k}" ${k === f.periode ? "selected" : ""}>${t}</option>`).join("")}</select></label>
        <label class="champ">Périmètre<select name="perimetre">${Object.entries(PERIMETRES).map(([k, t]) => `<option value="${k}" ${k === f.perimetre ? "selected" : ""}>${t}</option>`).join("")}</select></label>
        <label class="champ">Sévérité<select name="sev">${Object.entries(SEV_MIN).map(([k, t]) => `<option value="${k}" ${k === (f.sev || "") ? "selected" : ""}>${t}</option>`).join("")}</select></label>
        <label class="champ" data-max>Nombre d'alertes affichées<input name="max" type="number" min="1" max="200" value="${b.max || 20}"></label>
        <label class="champ tb-large">Éditeurs (séparés par des virgules, vide = tous)<input name="editeurs" list="tb-editeurs" value="${e(f.editeurs || "")}" placeholder="Microsoft, Fortinet…"></label>
        <datalist id="tb-editeurs">${eds.liste.slice(0, 2000).map(([, n]) => `<option value="${e(n)}">`).join("")}</datalist>
      </div>
      <fieldset><legend>Catégories (aucune cochée = toutes)</legend><div class="tb-cases">
        ${cat.categories.map((c) => `<label><input type="checkbox" name="categories" value="${e(c)}" ${(f.categories || []).includes(c) ? "checked" : ""}> ${e(c)}</label>`).join("")}
      </div></fieldset>
      <fieldset><legend>Produits précis (remplace périmètre et catégories)</legend><div class="tb-produits">
        ${groupes.map(([c, l]) => `<div><b>${e(c)}</b>${l.map((p) => `<label><input type="checkbox" name="produits" value="${p.id}" ${(f.produits || []).includes(p.id) ? "checked" : ""}> ${e(p.nom)}${sel.has(p.id) ? " ✓" : ""}</label>`).join("")}</div>`).join("")}
      </div></fieldset>
      <div class="tb-options">
        <label><input type="checkbox" name="kevSeul" ${f.kevSeul ? "checked" : ""}> Activement exploitées uniquement</label>
        <label class="option-parc"><input type="checkbox" name="parcVuln" ${f.parcVuln ? "checked" : ""}> Seulement les versions vulnérables installées sur notre parc</label>
        <label><input type="checkbox" name="masquerTraitees" ${f.masquerTraitees ? "checked" : ""}> Masquer les alertes patchées ou non concernées</label>
      </div>
      <div class="tb-boutons"><button class="btn" value="annuler">Annuler</button><button class="btn btn-principal" value="ok">${neuf ? "Ajouter" : "Enregistrer"}</button></div>
    </form></dialog>`);
    const form = d.querySelector("form");
    const majMax = () => { d.querySelector("[data-max]").style.display = ["liste", "kev"].includes(form.type.value) ? "" : "none"; };
    form.type.addEventListener("change", majMax);
    majMax();
    d.addEventListener("close", () => {
      if (d.returnValue === "ok") {
        b.type = form.type.value;
        b.titre = form.titre.value.trim();
        b.max = Math.max(1, Math.min(200, Number(form.max.value) || 20));
        b.filtre = {
          periode: form.periode.value, perimetre: form.perimetre.value, sev: form.sev.value,
          editeurs: form.editeurs.value.trim(),
          categories: [...form.querySelectorAll("[name=categories]:checked")].map((x) => x.value),
          produits: [...form.querySelectorAll("[name=produits]:checked")].map((x) => x.value),
          kevSeul: form.kevSeul.checked, parcVuln: form.parcVuln.checked, masquerTraitees: form.masquerTraitees.checked,
        };
        if (b.type === "compteur" && neuf) { b.w = 3; b.h = 2; }
        const i = config.blocs.findIndex((x) => x.id === b.id);
        if (i >= 0) config.blocs[i] = b; else config.blocs.push(b);
        sauver();
        rendre();
      }
      d.remove();
    });
    document.body.append(d);
    d.showModal();
  }

  // ----------------------------------------------- déplacement et redimension
  function brancherGrille() {
    const g = grille();
    let glisse = null;
    g.addEventListener("click", (ev) => {
      const s = ev.target.closest(".bloc-tableau");
      if (!s) return;
      const b = config.blocs.find((x) => x.id === s.dataset.id);
      if (ev.target.closest("[data-regler]")) dialogue(b);
      if (ev.target.closest("[data-supprimer]") && confirm(`Supprimer le bloc « ${b.titre || TYPES[b.type]} » ?`)) {
        config.blocs = config.blocs.filter((x) => x !== b);
        sauver();
        rendre();
      }
    });
    g.addEventListener("dragstart", (ev) => {
      const s = ev.target.closest(".bloc-tableau");
      if (!edition || !s) return;
      glisse = s.dataset.id;
      s.classList.add("glisse");
      ev.dataTransfer.effectAllowed = "move";
      ev.dataTransfer.setData("text/plain", glisse);
    });
    g.addEventListener("dragend", () => { glisse = null; g.querySelectorAll(".glisse,.cible").forEach((x) => x.classList.remove("glisse", "cible")); });
    g.addEventListener("dragover", (ev) => {
      if (!glisse) return;
      ev.preventDefault();
      g.querySelectorAll(".cible").forEach((x) => x.classList.remove("cible"));
      const s = ev.target.closest(".bloc-tableau");
      if (s && s.dataset.id !== glisse) s.classList.add("cible");
    });
    g.addEventListener("drop", (ev) => {
      if (!glisse) return;
      ev.preventDefault();
      const s = ev.target.closest(".bloc-tableau");
      const de = config.blocs.findIndex((x) => x.id === glisse);
      const [b] = config.blocs.splice(de, 1);
      if (s && s.dataset.id !== glisse) {
        const r = s.getBoundingClientRect();
        let vers = config.blocs.findIndex((x) => x.id === s.dataset.id);
        if (ev.clientX > r.left + r.width / 2) vers++;  // moitié droite : après le bloc
        config.blocs.splice(vers, 0, b);
      } else config.blocs.push(b);
      sauver();
      rendre();
    });
    // Redimensionnement à la souris, aligné sur la grille
    g.addEventListener("pointerdown", (ev) => {
      const p = ev.target.closest(".tb-poignee");
      if (!edition || !p) return;
      ev.preventDefault();
      const s = p.closest(".bloc-tableau");
      const b = config.blocs.find((x) => x.id === s.dataset.id);
      const st = getComputedStyle(g);
      const ecart = parseFloat(st.columnGap) || 14;
      const col = (g.clientWidth - ecart * (COLONNES - 1)) / COLONNES + ecart;
      const ligne = (parseFloat(st.gridAutoRows) || 84) + (parseFloat(st.rowGap) || 14);
      const x0 = ev.clientX, y0 = ev.clientY, w0 = b.w, h0 = b.h;
      p.setPointerCapture(ev.pointerId);
      const bouger = (m) => {
        b.w = Math.max(2, Math.min(COLONNES, Math.round(w0 + (m.clientX - x0) / col)));
        b.h = Math.max(1, Math.min(12, Math.round(h0 + (m.clientY - y0) / ligne)));
        s.style.gridColumn = `span ${b.w}`;
        s.style.gridRow = `span ${b.h}`;
      };
      const finir = () => {
        p.removeEventListener("pointermove", bouger);
        p.removeEventListener("pointerup", finir);
        sauver();
        rendre();
      };
      p.addEventListener("pointermove", bouger);
      p.addEventListener("pointerup", finir);
    });
  }

  // ------------------------------------------------------------- mode affichage
  function modeKiosque() {
    document.body.classList.add("kiosque");
    const barre = el(`<div class="kiosque-barre"><span class="marque">${V.ICONES.bouclier}<span>Veille CVE</span></span>
      <span class="kiosque-heure" id="kiosque-heure"></span><span id="kiosque-maj"></span>
      <a class="btn btn-petit kiosque-sortie" href="tableau.html">Quitter l'affichage</a></div>`);
    document.body.prepend(barre);
    V.afficherLogo();
    const heure = () => {
      document.getElementById("kiosque-heure").textContent =
        new Date().toLocaleString("fr-FR", { weekday: "long", day: "numeric", month: "long", hour: "2-digit", minute: "2-digit" });
    };
    heure();
    setInterval(heure, 20000);
  }
  async function actualiser(forcer) {
    const avant = idx && idx.maj;
    idx = await V.chargerIndex(forcer);
    if (forcer && idx.maj === avant) { rendre(); return; } // changement de jour, suivi modifié
    await chargerDonnees();
    rendre();
  }

  async function demarrer() {
    const kiosque = new URLSearchParams(location.search).get("kiosque") === "1";
    if (kiosque) modeKiosque();
    else V.entete("tableau");
    config = lireConfig();
    [idx, cat, eds] = await Promise.all([V.chargerIndex(), V.chargerCatalogue(), V.chargerEditeurs()]);
    if (!kiosque) {
      V.afficherMaj(idx);
      V.bandeauEtat(idx, document.getElementById("bandeau"));
      V.brancherActualiser(async () => { await chargerDonnees(); rendre(); });
    }
    await chargerDonnees();
    brancherGrille();
    rendre();
    // Actualisation automatique : nouvelles données toutes les 5 minutes (la collecte
    // est horaire), et nouvel affichage à chaque changement de jour.
    setInterval(() => actualiser(true).catch(() => {}), kiosque ? 5 * 60000 : 15 * 60000);
    window.addEventListener("storage", (ev) => { if ([V.CLES.suivi, V.CLES.tableau, V.CLES.selection].includes(ev.key)) { config = lireConfig(); rendre(); } });

    const outils = document.getElementById("outils");
    if (!outils) return;
    const bModifier = document.getElementById("btn-modifier");
    bModifier.addEventListener("click", () => {
      edition = !edition;
      bModifier.textContent = edition ? "Terminer la modification" : "Modifier le tableau";
      bModifier.classList.toggle("btn-principal", edition);
      document.getElementById("btn-ajouter").hidden = !edition;
      document.getElementById("aide-edition").hidden = !edition;
      rendre();
    });
    document.getElementById("btn-ajouter").addEventListener("click", () => dialogue(null));
    document.getElementById("btn-affichage").addEventListener("click", () => {
      document.documentElement.requestFullscreen?.().catch(() => {});
      location.href = "tableau.html?kiosque=1";
    });
    document.getElementById("btn-defaut").addEventListener("click", () => {
      if (!confirm("Remplacer le tableau actuel par le tableau par défaut ?")) return;
      config = DEFAUT();
      sauver();
      rendre();
    });
    document.getElementById("btn-exporter-tb").addEventListener("click", () => {
      const blob = new Blob([JSON.stringify({ format: "veille-cve-tableau", ...config }, null, 1)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "veille-cve-tableau.json";
      a.click();
      URL.revokeObjectURL(a.href);
    });
    document.getElementById("import-tb").addEventListener("change", async (ev) => {
      const f = ev.target.files[0];
      if (!f) return;
      try {
        const d = JSON.parse(await f.text());
        if (d.format !== "veille-cve-tableau" || !Array.isArray(d.blocs)) throw new Error("ce fichier n'est pas un tableau de bord");
        config = { version: 1, blocs: d.blocs };
        sauver();
        rendre();
        V.toast("Tableau de bord importé");
      } catch (err) { V.toast("Import impossible : " + err.message); }
      ev.target.value = "";
    });
  }

  return { demarrer };
})();
