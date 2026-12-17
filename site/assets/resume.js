/* Résumés Gemini générés à la demande, depuis le navigateur.

   La clé est saisie une fois et enregistrée uniquement dans ce navigateur
   (localStorage) : elle n'est jamais publiée sur le site ni dans le dépôt.
   Les fiches générées sont gardées en cache local. */
"use strict";

const Resume = (() => {
  const CLE_API = "veille.gemini_cle";
  const CLE_CACHE = "veille.fiches_locales";
  const CHAMPS = ["titre", "resume", "impact", "versions", "correctif", "contournement", "priorite"];

  const cle = () => localStorage.getItem(CLE_API) || "";
  const definirCle = (v) => (v ? localStorage.setItem(CLE_API, v.trim()) : localStorage.removeItem(CLE_API));
  const cache = () => V.lire(CLE_CACHE, {});
  const ficheLocale = (id) => cache()[id] || null;
  function garder(id, fiche) {
    const c = cache();
    c[id] = fiche;
    V.ecrire(CLE_CACHE, c);
  }
  function oublier(id) {
    const c = cache();
    delete c[id];
    V.ecrire(CLE_CACHE, c);
  }

  /* Mêmes textes sources que la collecte (scripts/veille/gemini.py : entree). */
  function entree(r, bulletins, nomsProduits) {
    const e = {
      id: r.id,
      produits_surveilles: nomsProduits,
      description_nvd: (r.description || "").slice(0, 2500),
      cvss: r.cvss || null,
      faiblesses: r.cwe || [],
      plages_versions_nvd: (r.plages || []).slice(0, 25),
    };
    if (r.kev) e.cisa_kev = { exploitee_activement: true, action_requise: r.kev.action, notes: (r.kev.notes || "").slice(0, 500) };
    const bs = bulletins.slice(0, 3).map((b) => ({
      reference: b.ref, titre: b.titre, resume: (b.resume || "").slice(0, 1200), risques: b.risques,
      systemes_affectes: (b.systemes || []).slice(0, 25), solution: (b.solution || "").slice(0, 1200),
      avis_editeurs: (b.avis_editeurs || []).slice(0, 8).map((a) => a.titre + " " + a.url),
    }));
    if (bs.length) e.bulletins_certfr = bs;
    e.references_correctifs = (r.references || [])
      .filter((x) => (x.tags || []).some((t) => ["Patch", "Vendor Advisory", "Mitigation"].includes(t)))
      .map((x) => x.url).slice(0, 10);
    return e;
  }

  let consignes = null;
  async function generer(r, bulletins, nomsProduits, modele) {
    if (!cle()) throw new Error("aucune clé Gemini enregistrée dans ce navigateur");
    if (!consignes) {
      const rep = await fetch("assets/gemini-consignes.txt", { cache: "no-cache" });
      consignes = await rep.text();
    }
    modele = modele || "gemini-flash-latest";
    const corps = {
      systemInstruction: { parts: [{ text: consignes }] },
      contents: [{ role: "user", parts: [{ text: JSON.stringify([entree(r, bulletins, nomsProduits)]) }] }],
      generationConfig: { temperature: 0.2, responseMimeType: "application/json" },
    };
    const rep = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(modele)}:generateContent`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-goog-api-key": cle() },
      body: JSON.stringify(corps),
    });
    if (!rep.ok) {
      let msg = `erreur ${rep.status}`;
      try { msg += " : " + ((await rep.json()).error || {}).message; } catch (e) { /* réponse non JSON */ }
      if (rep.status === 429) msg = "quota gratuit atteint pour le moment, réessayez plus tard";
      if (rep.status === 400 || rep.status === 403) msg += " (clé invalide ?)";
      throw new Error(msg);
    }
    const d = await rep.json();
    let texte = ((d.candidates || [])[0]?.content?.parts || []).filter((p) => !p.thought).map((p) => p.text || "").join("").trim();
    if (texte.startsWith("```")) texte = texte.replace(/^```(json)?/, "").replace(/```$/, "");
    let obj = JSON.parse(texte);
    if (Array.isArray(obj)) obj = Object.fromEntries(obj.map((o) => [o.id || o.cve, o]));
    const brut = obj[r.id] || Object.values(obj)[0];
    if (!brut || !brut.resume) throw new Error("réponse du modèle inutilisable");
    const fiche = Object.fromEntries(CHAMPS.map((k) => [k, String(brut[k] || "").trim()]));
    fiche.modele = modele;
    fiche.date = new Date().toISOString();
    fiche.locale = true;
    garder(r.id, fiche);
    return fiche;
  }

  return { cle, definirCle, ficheLocale, oublier, generer };
})();
