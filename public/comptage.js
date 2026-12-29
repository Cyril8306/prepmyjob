/* Comptage des visites : Umami, sur notre serveur, sans cookie. Même fichier sur tous nos sites, réglages dans la balise :
   data-id (site Umami), data-domaine, data-prive (pages jamais comptées), data-court (adresses dont on retire le numéro),
   data-refus (clé du bouton de refus déjà présent sur le site).
   Seuls partent : la page sans paramètre, le nom du site d'origine et la langue.
   Rien ne part si le navigateur demande à ne pas être suivi, ou après un refus avec le bouton <choix-comptage>. */
(function () {
  var b = document.currentScript || document.querySelector('script[data-id][src$="comptage.js"]');
  if (!b || window.umamiMinimal) return;
  var d = b.dataset, CLE = 'umami.disabled';
  var prive = d.prive && new RegExp(d.prive), court = d.court && new RegExp(d.court);
  var suiviRefuse = navigator.globalPrivacyControl === true || navigator.doNotTrack === '1';
  var arrete = function () {
    try {
      var v = d.refus && localStorage.getItem(d.refus);
      return localStorage.getItem(CLE) !== null || !!v && v !== 'false' && v !== 'null';
    } catch (e) { return false; }
  };

  window.umamiMinimal = function (type, p) {
    if (type !== 'event' || !p || arrete()) return null;
    var page = new URL(p.url, location.origin).pathname, origine = '';
    if (prive && prive.test(page)) return null;
    try { if (p.referrer && p.referrer.charAt(0) !== '/') origine = new URL(p.referrer).origin; } catch (e) {}
    return { website: p.website, hostname: d.domaine, language: p.language, referrer: origine, url: court ? page.replace(court, '$1') : page };
  };
  if (!suiviRefuse) {
    var s = document.createElement('script');
    s.async = true;
    s.src = 'https://stats.' + d.domaine + '/script.js';
    s.setAttribute('data-website-id', d.id);
    s.setAttribute('data-domains', d.domaine + ',www.' + d.domaine);
    s.setAttribute('data-before-send', 'umamiMinimal');
    document.head.appendChild(s);
  }

  var T = {
    fr: ['Ne plus compter mes visites', 'Compter à nouveau mes visites', 'Vos visites sont comptées, sans cookie.', 'Vos visites ne sont pas comptées dans ce navigateur.', "Votre navigateur bloque l'enregistrement : ce choix ne peut pas être conservé.", 'Votre navigateur demande à ne pas être suivi : vos visites ne sont pas comptées.'],
    en: ['Stop counting my visits', 'Count my visits again', 'Your visits are counted, without cookies.', 'Your visits are not counted in this browser.', 'Your browser blocks storage, so this choice cannot be saved.', 'Your browser asks not to be tracked: your visits are not counted.'],
    de: ['Meine Besuche nicht mehr zählen', 'Meine Besuche wieder zählen', 'Ihre Besuche werden gezählt, ohne Cookies.', 'Ihre Besuche werden in diesem Browser nicht gezählt.', 'Ihr Browser blockiert die Speicherung, diese Wahl kann nicht gespeichert werden.', 'Ihr Browser möchte nicht verfolgt werden: Ihre Besuche werden nicht gezählt.'],
    nl: ['Mijn bezoeken niet meer tellen', 'Mijn bezoeken weer tellen', 'Uw bezoeken worden geteld, zonder cookies.', 'Uw bezoeken worden in deze browser niet geteld.', 'Uw browser blokkeert opslag, deze keuze kan niet worden bewaard.', 'Uw browser vraagt om niet gevolgd te worden: uw bezoeken worden niet geteld.']
  };
  if (window.customElements && !customElements.get('choix-comptage')) customElements.define('choix-comptage', class extends HTMLElement {
    connectedCallback() {
      if (this.shadowRoot) return;
      var r = this.attachShadow({ mode: 'open' });
      var t = T[this.getAttribute('langue') || document.documentElement.lang.slice(0, 2)] || T.en;
      r.innerHTML = '<style>:host{display:block;margin:1rem 0}button{font:inherit;font-weight:600;color:inherit;background:transparent;border:1px solid currentColor;border-radius:8px;padding:.6rem 1.1rem;min-height:44px;cursor:pointer}button:focus-visible{outline:3px solid currentColor;outline-offset:2px}p{margin:.5rem 0 0;font-size:.9em}</style><button type="button"></button><p role="status"></p>';
      var bouton = r.querySelector('button'), p = r.querySelector('p');
      var montrer = function (echec) {
        var a = arrete();
        bouton.hidden = suiviRefuse;
        bouton.textContent = t[a ? 1 : 0];
        p.textContent = suiviRefuse ? t[5] : echec ? t[4] : t[a ? 3 : 2];
      };
      bouton.addEventListener('click', function () {
        try { if (arrete()) localStorage.removeItem(CLE); else localStorage.setItem(CLE, '1'); montrer(false); } catch (e) { montrer(true); }
      });
      montrer(false);
    }
  });
})();
