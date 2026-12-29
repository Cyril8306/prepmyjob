'use strict';
/**
 * PrepMyJob — relais sécurisé vers l'API Anthropic + pass payant (Stripe).
 * Écoute en local (127.0.0.1) ; nginx sert les pages statiques et transmet /api/ ici.
 *
 * Protections :
 *  - les consignes envoyées à l'IA sont écrites ICI : la page n'envoie que ses données (CV, offre, réponse),
 *    le relais ne peut donc pas servir à autre chose qu'à PrepMyJob
 *  - origine obligatoire = prepmyjob.com (ou localhost pour les tests)
 *  - modèle imposé par le serveur (variable MODEL), max_tokens fixé par étape, tailles plafonnées
 *  - étapes gratuites (analyse, lecture d'image, lecture d'une annonce par son lien) : quota par IP et par jour
 *    + plafond global par jour
 *  - étapes payantes (questions, simulation, lettre, plan des écarts, remarques sur le CV) : pass vérifié ici (30 jours, 15 offres, 225 générations)
 *  - lecture d'annonce par lien : http(s) seulement, ports 80/443, adresses internes refusées au moment
 *    même de la connexion, 4 redirections et 4 Mo au plus, 10 s
 *  - aucun CV ni offre n'est écrit dans les journaux ni sur le disque : un pass ne garde que des empreintes
 *    (e-mail, offres), des compteurs et la référence du paiement
 */
const http = require('http');
const https = require('https');
const dns = require('dns');
const net = require('net');
const zlib = require('zlib');
const tls = require('tls');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// Chargement minimal du fichier .env (pas de dépendance)
try {
  const envFile = path.join(__dirname, '..', '.env');
  if (fs.existsSync(envFile)) {
    for (const line of fs.readFileSync(envFile, 'utf8').split(/\r?\n/)) {
      const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
      if (m && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
    }
  }
} catch (e) { /* ignoré */ }

const PORT = parseInt(process.env.PORT || '5100', 10);
const HOST = '127.0.0.1';
const KEY = process.env.ANTHROPIC_API_KEY || '';
const MODEL = process.env.MODEL || 'claude-sonnet-4-6';
const STRIPE_KEY = process.env.STRIPE_SECRET_KEY || '';
const SITE_URL = (process.env.SITE_URL || 'https://prepmyjob.com').replace(/\/$/, '');
const SMTP_HOST = process.env.SMTP_HOST || 'smtp.hostinger.com';
const SMTP_USER = process.env.SMTP_USER || 'contact@prepmyjob.com';
const SMTP_PASS = process.env.SMTP_PASS || '';
const MAX_BODY = 8 * 1024 * 1024;           // images de CV comprises
const PER_IP_DAY = parseInt(process.env.PER_IP_DAY || '60', 10);   // appels gratuits par IP et par jour
const GLOBAL_DAY = parseInt(process.env.GLOBAL_DAY || '400', 10);  // appels gratuits par jour, tout le site
const ACCOUNT_IP_DAY = 30;                  // paiement, activation, récupération, rétractation : par IP et par jour
const ALLOWED_HOSTS = new Set(['prepmyjob.com', 'www.prepmyjob.com', 'localhost', '127.0.0.1']);
const IMAGE_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/gif']);

// Le pass (CGV : public/cgv.html). Le texte de la case doit rester identique à celui de public/app.html.
const PASS_PRICE_CENTS = 1400;
const PASS_DAYS = 30;
const PASS_OFFRES = 15;
const PASS_CALLS = 225; // 15 préparations complètes : 14 générations chacune (2 questions, 8 réponses notées, lettre, écarts, vérification, remarques)
const RETRACT_DAYS = 14;
const CGV_VERSION = '2026-12-29';
const CONSENT_TEXT = "J'accepte les conditions générales de vente et je demande l'accès immédiat au pass. Je reconnais qu'en cas de rétractation dans les 14 jours, seule la part non utilisée me sera remboursée.";
const DAY_MS = 86400000;

const DATA_DIR = path.join(__dirname, '..', 'data');
const PASS_FILE = path.join(DATA_DIR, 'passes.json');
const RETRACT_FILE = path.join(DATA_DIR, 'retractations.json');
const OUTBOX = path.join(DATA_DIR, 'outbox');
fs.mkdirSync(OUTBOX, { recursive: true });

// Secret local : les e-mails ne sont gardés que sous forme d'empreinte, illisible sans ce fichier.
const SECRET_FILE = path.join(DATA_DIR, 'secret.txt');
let SECRET = '';
try { SECRET = fs.readFileSync(SECRET_FILE, 'utf8').trim(); } catch (e) { /* 1er démarrage */ }
if (!SECRET) { SECRET = crypto.randomBytes(32).toString('hex'); fs.writeFileSync(SECRET_FILE, SECRET, { mode: 0o600 }); }
const emailKey = (e) => crypto.createHmac('sha256', SECRET).update(String(e || '').trim().toLowerCase()).digest('hex');
const offreKey = (o) => crypto.createHash('sha256').update(String(o).replace(/\s+/g, ' ').trim()).digest('hex').slice(0, 16);
const EMAIL_RE = /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]{2,}$/;

function readJson(file, fallback) { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { return fallback; } }
function writeJson(file, data) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data), { mode: 0o600 });
  fs.renameSync(tmp, file);
}
const passes = Object.assign(Object.create(null), readJson(PASS_FILE, {}));
const getPass = (id) => (typeof id === 'string' && /^pmj_[a-f0-9]{32}$/.test(id) ? passes[id] || null : null);
function savePasses() {
  const limit = Date.now() - 365 * DAY_MS; // effacés un an après expiration
  for (const [id, p] of Object.entries(passes)) if (p.expires < limit) delete passes[id];
  writeJson(PASS_FILE, passes);
}

// ── Statistiques de fréquentation : compteurs agrégés par jour, sans cookie, sans IP ni identifiant enregistrés.
// Lecture : GET /api/stats?k=<clé> (la clé est dérivée du secret local ; deploy/install.sh affiche le lien).
const STATS_FILE = path.join(DATA_DIR, 'stats.json');
const STATS_KEY = crypto.createHmac('sha256', SECRET).update('stats').digest('hex').slice(0, 24);
const STATS_DAYS = 395; // 13 mois
const EVENTS = ['visite', 'appli', 'analyse', 'questions', 'simulation', 'lettre', 'ecarts', 'verif', 'remarques', 'paiement_vu', 'paiement_ouvert', 'pass_paye', 'pass_offert', 'exemple'];
const CLIENT_EVENTS = new Set(['visite', 'appli', 'paiement_vu', 'exemple']);
const stats = Object.assign(Object.create(null), readJson(STATS_FILE, {}));
let statsDirty = false;
const jourParis = () => new Date().toLocaleDateString('sv-SE', { timeZone: 'Europe/Paris' }); // AAAA-MM-JJ
function compter(ev, page, source) {
  if (!EVENTS.includes(ev)) return;
  const j = jourParis();
  const s = stats[j] || (stats[j] = { ev: {}, src: {}, pages: {} });
  s.ev[ev] = (s.ev[ev] || 0) + 1;
  if (source) s.src[source] = (s.src[source] || 0) + 1;
  if (page && (s.pages[page] || Object.keys(s.pages).length < 200)) s.pages[page] = (s.pages[page] || 0) + 1;
  statsDirty = true;
}
function saveStats() {
  if (!statsDirty) return;
  statsDirty = false;
  const limite = new Date(Date.now() - STATS_DAYS * DAY_MS).toISOString().slice(0, 10);
  for (const j of Object.keys(stats)) if (j < limite) delete stats[j];
  writeJson(STATS_FILE, stats);
}
setInterval(saveStats, 60000).unref();
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => { try { saveStats(); } finally { process.exit(0); } });
/** Provenance d'une entrée sur le site : paramètre utm_source, sinon le domaine d'origine. Les pages internes ne comptent pas. */
function sourceDe(referrer, utm) {
  const u = String(utm || '').toLowerCase().replace(/[^a-z0-9_-]/g, '').slice(0, 30);
  if (u.startsWith('chatgpt')) return 'chatgpt'; // utm_source=chatgpt.com
  if (u) return u;
  let h = '';
  try { h = new URL(String(referrer || '')).hostname.replace(/^www\./, ''); } catch (e) { return 'direct'; }
  if (!h) return 'direct';
  if (h.endsWith('prepmyjob.com') || h.endsWith('prepmyjob.fr')) return null;
  const connus = [['tiktok', 'tiktok'], ['google', 'google'], ['bing', 'bing'], ['chatgpt', 'chatgpt'], ['openai', 'chatgpt'], ['perplexity', 'perplexity'],
    ['claude.ai', 'claude'], ['gemini', 'gemini'], ['facebook', 'facebook'], ['instagram', 'instagram'], ['linkedin', 'linkedin'], ['reddit', 'reddit'],
    ['youtube', 'youtube'], ['duckduckgo', 'duckduckgo'], ['qwant', 'qwant'], ['ecosia', 'ecosia'], ['t.co', 'x'], ['x.com', 'x']];
  const c = connus.find(([k]) => h.includes(k));
  return c ? c[1] : 'autre site';
}
const BOT_RE = /bot|crawl|spider|slurp|preview|headless|lighthouse|monitor|curl|wget|python|node-fetch|go-http/i;
const perIpEv = new Map();

// État réel de la clé IA : une clé expirée ou révoquée ne se voit pas autrement (incident du 03/11/2026).
let IA_OK = null;
async function verifierIA() {
  if (!KEY) { IA_OK = false; return; }
  try {
    const r = await fetch('https://api.anthropic.com/v1/models?limit=1', {
      headers: { 'x-api-key': KEY, 'anthropic-version': '2023-06-01' }, signal: AbortSignal.timeout(10000),
    });
    if (IA_OK !== r.ok) console.log(`${new Date().toISOString()} ia_cle=${r.ok ? 'OK' : 'REFUSEE status=' + r.status}`);
    IA_OK = r.ok;
  } catch (e) { /* réseau indisponible : on garde le dernier état connu */ }
}
setInterval(verifierIA, 30 * 60000).unref();

let day = '';
let globalCount = 0;
const perIp = new Map();
const perIpAccount = new Map();

function rollDay() {
  const today = new Date().toISOString().slice(0, 10);
  if (today !== day) { day = today; globalCount = 0; perIp.clear(); perIpAccount.clear(); perIpEv.clear(); }
}

function send(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
}
const fail = (res, status, message, type) => send(res, status, { error: { type: type || 'proxy_error', message } });

function originAllowed(req) {
  const origin = req.headers['origin'];
  if (!origin) return false;
  try { return ALLOWED_HOSTS.has(new URL(origin).hostname); } catch (e) { return false; }
}

function ipKeyOf(req) {
  const xr = req.headers['x-real-ip'];
  const ip = (typeof xr === 'string' && xr) || req.socket.remoteAddress || 'inconnue';
  return crypto.createHash('sha256').update(ip).digest('hex').slice(0, 16);
}
function limitAccount(req) {
  const k = ipKeyOf(req), n = perIpAccount.get(k) || 0;
  if (n >= ACCOUNT_IP_DAY) return false;
  perIpAccount.set(k, n + 1);
  return true;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(Object.assign(new Error('too_large'), { code: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

const str = (v, max, min) => (typeof v === 'string' && v.trim().length >= (min || 1) && v.length <= max ? v : null);
const euros = (cents) => (cents / 100).toFixed(2).replace('.', ',') + ' €';
const dateFr = (ms) => new Date(ms).toLocaleDateString('fr-FR', { timeZone: 'Europe/Paris', day: 'numeric', month: 'long', year: 'numeric' });
const dateHeureFr = (ms) => new Date(ms).toLocaleString('fr-FR', { timeZone: 'Europe/Paris', day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });

/* ---------- Consignes IA (une par étape) ---------- */
const Q_FORMAT = " JSON array: [{\"cat\":\"catégorie courte\",\"q\":\"la question\",\"why\":\"pourquoi le recruteur pose ça + sur quel élément du CV ça s'appuie\",\"model\":\"réponse type complète à la 1ère personne, 3-6 phrases, ancrée sur le parcours réel du candidat\",\"tips\":\"1 conseil court\"}]";
// 14 questions = 2 demandes de 7 en parallèle : une demande de 14 dépasse 4 000 tokens et ~110 s.
const Q_LOTS = [
  "Génère 7 questions d'entretien : 1 de présentation, 2 de motivation (pour le poste et pour l'entreprise), 4 sur les compétences techniques du poste.",
  "Génère 7 questions d'entretien : 2 comportementales (méthode STAR), 2 mises en situation concrètes du poste, 2 questions pièges sur les points faibles du CV par rapport à l'offre, 1 question de clôture.",
];
/* Règle commune à tout ce que le candidat dira ou enverra. Tests du 26/12/2026 : sans la liste précise, l'IA ajoutait
   « disponible immédiatement », « heures supplémentaires », « vérification croisée »… */
const REGLE_FAITS = "RÈGLE ABSOLUE SUR LES FAITS : toute phrase sur le passé ou la situation du candidat doit pouvoir être surlignée dans le CV. Interdits s'ils ne sont pas écrits dans le CV : la façon dont une tâche était faite (contrôle, vérification, relance, méthode, fichier), le détail de ce qu'elle contenait, la façon dont un outil a été appris ou le niveau atteint, un résultat (« sans erreur », « dans les délais »), une anecdote, un problème rencontré, une qualité prouvée par un fait absent, ce que le candidat a aimé, le type de clients servis, la connaissance d'une région ou d'un métier, une initiative, un travail fait « seul », sa disponibilité, un lieu ou une durée. Reprends les tâches avec leur objet exact : « contrats fournisseurs » ne devient jamais « contrats », « transmettre » ne devient jamais « contrôler » ou « préparer ». L'offre décrit ce que veut l'employeur : ne présente jamais une de ses missions comme déjà exercée, et n'affirme rien sur l'entreprise qui ne soit pas dans l'offre. N'écris jamais que les missions de l'offre « correspondent » à ce que le candidat a fait, ni qu'il les « maîtrise » ou les « connaît déjà » : nomme la tâche exacte du CV, puis dis au futur ou au conditionnel à quoi elle servirait dans le poste. N'écris jamais que le candidat a fait des recherches sur l'entreprise, la suit, la connaît ou l'admire. Un stage ou un diplôme cité sans détail reste sans détail : donne son intitulé, sa durée et son lieu, jamais les tâches, gestes ou connaissances qu'il aurait apportés ; ne les déduis pas de l'offre. N'écris pas que le candidat travaillait en équipe, « en collaboration » ou « en coordination » si le CV ne le dit pas. ";
const REGLE_CROCHETS = "Quand un détail manque, laisse le candidat le donner : écris entre crochets ce qu'il doit compléter, par exemple [citez un contrôle que vous faisiez réellement]. Pour une question qui demande un souvenir (erreur, conflit, urgence), le récit entier est entre crochets ; seule sa structure est guidée. Si la question porte sur un stage ou une formation que le CV ne détaille pas, n'écris ni « j'ai pu observer » ni « j'ai participé » : cite l'intitulé, puis laisse tout le contenu entre crochets. Pour « pourquoi notre entreprise ? », appuie-toi sur ce que dit l'offre, puis laisse entre crochets ce que le candidat aura trouvé lui-même, par exemple [citez un fait vérifié sur le site de l'entreprise]. Ce que le candidat FERAIT dans le futur poste peut être proposé librement, au conditionnel ou au futur. Avant de répondre, relis chaque phrase au passé ou au présent et supprime ce qui n'est pas dans le CV.";
// Remarques du recruteur en face des passages du CV : 1 dans l'analyse gratuite, toutes avec le pass (étape « remarques »).
const REGLE_REMARQUES = "Une remarque de recruteur porte uniquement sur les compétences, les tâches, les outils, les résultats, les durées ou les périodes non expliquées, comparés à l'offre. Elle ne porte JAMAIS sur le nom, l'âge, le sexe, l'origine, la nationalité, l'adresse, la situation de famille, la grossesse, la santé, le handicap, la religion, les opinions, l'engagement syndical, la photo ou les loisirs, et ne les évoque pas. Elle est directe mais respectueuse. ";
const STEPS = {
  analyse: {
    paid: false, max: 2300,
    build(d) {
      const cv = str(d.cv, 60000, 30), offre = str(d.offre, 60000, 30);
      if (!cv || !offre) return null;
      return {
        system: "Tu es un recruteur senior et coach carrière. Analyse l'adéquation entre un CV et une offre d'emploi. Détecte la langue de l'offre et réponds DANS CETTE LANGUE. " + REGLE_REMARQUES + "Réponds UNIQUEMENT en JSON valide, sans texte autour.",
        content: "OFFRE D'EMPLOI:\n" + offre + "\n\nCV DU CANDIDAT:\n" + cv + "\n\nRéponds en JSON: {\"langue\":\"fr/en/es/de\",\"poste\":\"intitulé du poste visé\",\"score\":nombre 0-100 d'adéquation,\"resume\":\"1 phrase de synthèse\",\"forces\":[\"3-4 atouts concrets du candidat pour CE poste\"],\"risques\":[\"2-3 points faibles ou manques à anticiper en entretien\"],\"axes\":[\"2-3 conseils pour cartonner l'entretien\"],\"piege\":{\"q\":\"LA question la plus difficile que ce recruteur posera à CE candidat, formulée comme le recruteur la dirait, appuyée sur le plus gros écart entre le CV et l'offre\",\"pourquoi\":\"1 phrase : quel élément de l'offre et quel manque du CV déclenchent cette question\"},\"passages\":[{\"texte\":\"passage du CV\",\"remarque\":\"remarque du recruteur\"}]}. Ne donne PAS de réponse à la question piège. Pour \"passages\", choisis 3 ou 4 passages du CV qui feront réagir ce recruteur, du plus important au moins important. \"texte\" : 3 à 15 mots consécutifs recopiés MOT POUR MOT depuis le CV, sans rien corriger, sans nom ni coordonnées, chaque passage à un endroit différent. \"remarque\" : UNIQUEMENT pour le premier passage, 1 ou 2 phrases que le recruteur dirait au candidat (« Je vois que vous… »), précises, sur ce qui manque, reste flou ou l'interroge face à l'offre ; pour les autres passages, laisse une chaîne vide. Le premier passage aborde si possible un autre sujet que la question piège.",
      };
    },
  },
  ocr: {
    paid: false, max: 2000,
    build(d) {
      const im = d.image;
      if (!im || !IMAGE_TYPES.has(im.media_type) || !str(im.data, MAX_BODY)) return null;
      return { content: [
        { type: 'image', source: { type: 'base64', media_type: im.media_type, data: im.data } },
        { type: 'text', text: "Transcris fidelement et integralement tout le texte present dans cette image (CV ou offre d'emploi). Renvoie uniquement le texte brut, sans commentaire ni ajout." },
      ] };
    },
  },
  questions: {
    paid: true, max: 4000, offre: true,
    build(d) {
      const cv = str(d.cv, 60000, 30), offre = str(d.offre, 60000, 30), lot = Q_LOTS[d.lot];
      if (!cv || !offre || !lot) return null;
      return {
        system: "Tu es un recruteur expert qui prépare un candidat à son entretien. Génère des questions RÉALISTES que le recruteur posera, basées sur le CV et l'offre. Chaque question doit avoir une réponse type rédigée À LA PREMIÈRE PERSONNE (comme si le candidat la disait), ancrée sur SON parcours réel. " + REGLE_FAITS + REGLE_CROCHETS + " Réponds dans la langue de l'offre. UNIQUEMENT du JSON valide.",
        content: "OFFRE:\n" + offre + "\n\nCV:\n" + cv + "\n\n" + lot + Q_FORMAT,
      };
    },
  },
  eval: {
    paid: true, max: 1800,
    build(d) {
      const cv = str(d.cv, 60000, 30), q = str(d.question, 2000), ans = str(d.answer, 10000, 10);
      if (!cv || !q || !ans) return null;
      return {
        system: "Tu es un recruteur " + (d.hard === true ? "exigeant et critique" : "bienveillant mais honnête") + ". Évalue la réponse d'un candidat en entretien. Dans la version améliorée, garde les faits donnés par le candidat dans sa réponse : ils comptent comme s'ils étaient dans le CV. " + REGLE_FAITS + REGLE_CROCHETS + " Réponds dans la langue de la question. UNIQUEMENT du JSON valide.",
        content: "CONTEXTE CV:\n" + cv.slice(0, 12000) + "\n\nQUESTION POSÉE:\n" + q + "\n\nRÉPONSE DU CANDIDAT:\n" + ans + "\n\nÉvalue. JSON: {\"note\":0-10,\"bien\":[\"ce qui marche, 1-3 points\"],\"manque\":[\"ce qui manque ou à améliorer, 1-3 points\"],\"version\":\"une version améliorée de la réponse à la 1ère personne\"}",
      };
    },
  },
  ecarts: {
    paid: true, max: 2200, offre: true,
    build(d) {
      const cv = str(d.cv, 60000, 30), offre = str(d.offre, 60000, 30), piege = d.piege ? str(d.piege, 600) : '';
      if (!cv || !offre || piege === null) return null;
      return {
        system: "Tu es un coach d'entretien d'embauche exigeant et honnête. Tu aides un candidat à combler, pour l'entretien, les écarts entre son CV et l'offre. Règles absolues : ne conseille JAMAIS de mentir ni d'inventer une expérience, un diplôme ou un chiffre ; appuie-toi uniquement sur ce qui figure dans le CV ; ne cite AUCUN lien, site, formation ou organisme précis. " + REGLE_FAITS + REGLE_CROCHETS + " Détecte la langue de l'offre et réponds DANS CETTE LANGUE. Réponds UNIQUEMENT en JSON valide, sans texte autour.",
        content: "OFFRE:\n" + offre + "\n\nCV:\n" + cv + "\n\nIdentifie les 3 ou 4 écarts les plus importants entre ce que demande l'offre et ce que montre le CV, du plus important au moins important." + (piege ? "\n\nQUESTION PIÈGE QUE LE RECRUTEUR VA POSER:\n" + piege : "") + "\n\nJSON: {\"piege_reponse\":\"" + (piege ? "réponse type à cette question piège, à la 1re personne, 3 à 5 phrases, honnête, appuyée sur le CV" : "") + "\",\"ecarts\":[{\"ecart\":\"l'écart en 1 phrase concrète (ce que demande l'offre / ce qui manque dans le CV)\",\"importance\":\"élevée|moyenne\",\"presenter\":\"comment le présenter honnêtement en entretien, en le reliant à une expérience réelle du CV (2 phrases max)\",\"preparer\":[\"2 ou 3 choses concrètes à préparer ou réviser d'ici l'entretien\"],\"phrase\":\"la phrase prête à dire, à la 1re personne, honnête, appuyée sur le CV\"}]}",
      };
    },
  },
  remarques: {
    // Même offre que le reste de la préparation : une offre n'est comptée qu'une fois.
    paid: true, max: 2200, offre: true,
    build(d) {
      const cv = str(d.cv, 60000, 30), offre = str(d.offre, 60000, 30), premiere = d.premiere ? str(d.premiere, 1000) : '';
      if (!cv || !offre || premiere === null || !Array.isArray(d.passages) || !d.passages.length || d.passages.length > 5) return null;
      if (!d.passages.every((x) => str(x, 400))) return null;
      return {
        system: "Tu es un recruteur senior, puis un coach d'entretien honnête. En face de chaque passage du CV, tu écris d'abord la remarque du recruteur, puis ce que le candidat peut lui répondre. " + REGLE_REMARQUES + REGLE_FAITS + REGLE_CROCHETS + " Détecte la langue de l'offre et réponds DANS CETTE LANGUE. Réponds UNIQUEMENT en JSON valide, sans texte autour.",
        content: "OFFRE:\n" + offre + "\n\nCV:\n" + cv + "\n\nPASSAGES DU CV:\n" + d.passages.map((x, i) => (i + 1) + ". " + x).join('\n') + (premiere ? "\n\nREMARQUE DÉJÀ FAITE SUR LE PASSAGE 1 (recopie-la telle quelle) :\n" + premiere : '') + "\n\nJSON: {\"remarques\":[{\"n\":numéro du passage,\"remarque\":\"1 ou 2 phrases que le recruteur dirait au candidat sur ce passage : ce qui manque, reste flou ou l'interroge face à l'offre\",\"reponse\":\"ce que le candidat peut répondre, à la 1re personne, 2 à 4 phrases, honnête, appuyé sur le CV\"}]}. Un objet par passage, dans l'ordre.",
      };
    },
  },
  verif: {
    // Même offre que le plan : aucune offre supplémentaire n'est comptée.
    paid: true, max: 2800, offre: true,
    build(d) {
      const cv = str(d.cv, 60000, 30), offre = str(d.offre, 60000, 30), plan = str(d.plan, 20000, 20);
      if (!cv || !offre || !plan) return null;
      return {
        system: "Tu es un relecteur factuel impitoyable. Tu compares un plan de préparation d'entretien au CV du candidat. Pour chaque affirmation sur le passé du candidat (tâche, outil, méthode, chiffre, responsabilité, résultat, contrôle effectué), vérifie qu'elle figure dans le CV. Si elle n'y figure pas, ou si elle exagère le CV (par exemple « je vérifiais » alors que le CV dit « je transmettais »), réécris-la pour qu'elle colle exactement au CV, ou remplace-la par une consigne entre crochets que le candidat complétera, par exemple [citez un contrôle que vous faisiez réellement]. Ne touche pas aux conseils, aux choses à préparer ni aux crochets déjà présents. Garde la même langue. Réponds UNIQUEMENT avec le JSON corrigé, même structure, sans texte autour.",
        content: "CV:\n" + cv + "\n\nOFFRE (pour contexte):\n" + offre.slice(0, 6000) + "\n\nPLAN À VÉRIFIER (JSON):\n" + plan + "\n\nRenvoie le JSON corrigé : {\"piege_reponse\":\"...\",\"ecarts\":[{\"ecart\":\"...\",\"importance\":\"...\",\"presenter\":\"...\",\"preparer\":[\"...\"],\"phrase\":\"...\"}],\"corrections\":nombre d'affirmations corrigées}",
      };
    },
  },
  lettre: {
    paid: true, max: 2000, offre: true,
    build(d) {
      const cv = str(d.cv, 60000, 30), offre = str(d.offre, 60000, 30), lm = d.lm ? str(d.lm, 30000) : '';
      if (!cv || !offre || lm === null) return null;
      return {
        system: "Tu es un expert en candidatures. Rédige une lettre de motivation percutante, sincère et personnalisée, basée sur le CV et l'offre. Détecte la langue de l'offre et rédige DANS CETTE LANGUE. Pas de placeholders type [Nom], utilise les vraies infos du CV. " + REGLE_FAITS + "Si une information manque, écris la phrase sans elle, sans crochets. N'annonce une disponibilité que si le CV la donne. Avant de répondre, relis chaque phrase et supprime ce qui n'est pas dans le CV. Seule exception : n'écris jamais de date toi-même ; là où la lettre porte la date, écris exactement {{DATE}} (elle sera remplacée automatiquement par la date du jour complète). Texte brut uniquement : aucune mise en forme Markdown (pas d'astérisques, pas de dièses). Réponds uniquement avec le texte de la lettre.",
        content: "OFFRE:\n" + offre + "\n\nCV:\n" + cv + (lm ? "\n\nANCIENNE LETTRE (pour le style/infos):\n" + lm : "") + "\n\nRédige la lettre de motivation complète, prête à envoyer.",
      };
    },
  },
};

/* ---------- Relecture automatique de la lettre ---------- */
// Une seconde demande compare chaque phrase de la lettre au CV et retire ce qui n'y figure pas.
// En cas d'échec ou de réponse douteuse, la première lettre est renvoyée telle quelle.
const LETTRE_MARQUE = '===LETTRE===';
function relectureLettre(d, lettre) {
  const lm = typeof d.lm === 'string' ? d.lm.trim() : '';
  return {
    system: "Tu es un relecteur factuel impitoyable. Tu compares une lettre de motivation au CV du candidat, avant son envoi à un employeur. Seuls le CV" + (lm ? " et l'ancienne lettre écrite par le candidat" : '') + " prouvent un fait sur son passé ou sa situation ; l'offre n'en prouve aucun. " + REGLE_FAITS + "Corrige aussi les déductions : habitude, aisance, rigueur, familiarité, connaissance ou méthode « éprouvée » tirées d'une tâche ; poste présenté comme actuel alors que le CV lui donne une fin. Travaille en deux temps. D'abord, liste en quelques mots chaque affirmation sur le candidat, suivie de OUI et des mots exacts du CV, ou de NON. Ensuite, écris une ligne contenant uniquement " + LETTRE_MARQUE + " puis la lettre corrigée en entier : supprime ou réécris chaque affirmation NON au plus près du CV, garde le reste mot pour mot, avec des transitions naturelles. Une motivation, ou ce que le candidat ferait dans le poste, peut rester au futur ou au conditionnel. N'ajoute aucun fait et aucun crochet. Garde la langue, la mise en page, la formule de politesse et le repère {{DATE}} s'il est présent. Texte brut, sans Markdown, rien après la lettre.",
    content: "CV:\n" + d.cv + (lm ? "\n\nANCIENNE LETTRE DU CANDIDAT:\n" + lm : '') + "\n\nOFFRE (pour contexte):\n" + d.offre.slice(0, 6000) + "\n\nLETTRE À VÉRIFIER:\n" + lettre,
  };
}
// Renvoie la lettre corrigée, ou null si la réponse n'est pas exploitable.
function lettreRelue(data, avant) {
  if (!data || data.stop_reason !== 'end_turn' || !Array.isArray(data.content)) return null;
  const brut = data.content.filter((c) => c.type === 'text').map((c) => c.text).join('');
  const i = brut.lastIndexOf(LETTRE_MARQUE);
  if (i < 0) return null;
  const t = brut.slice(i + LETTRE_MARQUE.length).trim();
  if (t.length < avant.length * 0.4 || t.length > avant.length * 1.5) return null;
  if (avant.includes('{{DATE}}') && !t.includes('{{DATE}}')) return null;
  return t;
}

/* ---------- Stripe (API REST, sans dépendance) ---------- */
async function stripe(method, pathname, params, idempotencyKey) {
  const qs = params ? new URLSearchParams(params).toString() : '';
  const headers = { Authorization: 'Bearer ' + STRIPE_KEY, 'Content-Type': 'application/x-www-form-urlencoded' };
  if (idempotencyKey) headers['Idempotency-Key'] = idempotencyKey; // une même opération n'est jamais exécutée deux fois
  const r = await fetch('https://api.stripe.com/v1/' + pathname + (method === 'GET' && qs ? '?' + qs : ''), {
    method,
    headers,
    body: method === 'GET' ? undefined : qs,
    signal: AbortSignal.timeout(20000),
  });
  const d = await r.json();
  // Message exact de Stripe dans le journal du serveur (pm2 logs) : une panne se diagnostique en une fois
  if (!r.ok) throw Object.assign(new Error(((d.error && [d.error.type, d.error.code, d.error.message].filter(Boolean).join(' / ')) || 'stripe').slice(0, 400)), { status: r.status });
  return d;
}
const sessionPaid = (s) => s && s.status === 'complete' && (s.payment_status === 'paid' || s.payment_status === 'no_payment_required')
  && s.metadata && s.metadata.produit === 'pass30';

/* ---------- E-mails (SMTP de la boîte contact@, sans dépendance) ---------- */
let MAIL_OK = false;
function smtp(commands) {
  return new Promise((resolve, reject) => {
    const sock = tls.connect(465, SMTP_HOST, { servername: SMTP_HOST });
    sock.setEncoding('utf8');
    sock.setTimeout(20000, () => { sock.destroy(); reject(new Error('smtp_delai')); });
    sock.on('error', reject);
    let buf = '', i = 0;
    sock.on('data', (chunk) => {
      buf += chunk;
      if (!buf.endsWith('\r\n')) return;
      const lines = buf.split('\r\n');
      const last = lines[lines.length - 2];
      if (!last || !/^\d{3} /.test(last)) return;          // réponse incomplète
      buf = '';
      const [cmd, expected] = commands[i];
      if (String(last).slice(0, 1) !== String(expected).slice(0, 1)) { sock.destroy(); return reject(new Error('smtp_' + last.slice(0, 3) + (cmd ? '_' + cmd.split(' ')[0] : ''))); }
      i += 1;
      if (i >= commands.length) { sock.end(); return resolve(true); }
      sock.write(commands[i][0] + '\r\n');
    });
  });
}
const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
const smtpLogin = () => [[null, 220], ['EHLO prepmyjob.com', 250], ['AUTH PLAIN ' + b64('\0' + SMTP_USER + '\0' + SMTP_PASS), 235]];
/** Envoie un e-mail texte. Sans mot de passe SMTP, il est rangé dans data/outbox (trace) au lieu d'être envoyé. */
async function sendMail(to, subject, text, bcc) {
  const mail = [
    `From: PrepMyJob <${SMTP_USER}>`, `To: <${to}>`, `Subject: =?UTF-8?B?${b64(subject)}?=`,
    `Date: ${new Date().toUTCString()}`, `Message-ID: <${crypto.randomBytes(12).toString('hex')}@prepmyjob.com>`,
    'MIME-Version: 1.0', 'Content-Type: text/plain; charset=UTF-8', 'Content-Transfer-Encoding: base64', '',
    b64(text).replace(/.{76}/g, '$&\r\n'),
  ].join('\r\n');
  if (!SMTP_PASS) {
    fs.writeFileSync(path.join(OUTBOX, Date.now() + '-' + crypto.randomBytes(3).toString('hex') + '.txt'), `To: ${to}\nSubject: ${subject}\n\n${text}`, { mode: 0o600 });
    return false;
  }
  const rcpts = [to].concat(bcc && bcc !== to ? [bcc] : []);
  await smtp([...smtpLogin(), [`MAIL FROM:<${SMTP_USER}>`, 250], ...rcpts.map((r) => [`RCPT TO:<${r}>`, 250]),
    ['DATA', 354], [mail + '\r\n.', 250], ['QUIT', 221]]);
  return true;
}

// Texte des CGV joint à la confirmation de commande (une seule source : public/cgv.html)
function cgvText() {
  try {
    const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'cgv.html'), 'utf8');
    const m = html.match(/<article id="cgv">([\s\S]*?)<\/article>/);
    return (m ? m[1] : '')
      .replace(/<h[12][^>]*>/g, '\n\n').replace(/<\/h[12]>/g, '\n').replace(/<li[^>]*>/g, '\n- ')
      .replace(/<\/p>|<br\s*\/?>|<\/tr>/g, '\n').replace(/<\/t[hd]>/g, ' ').replace(/<[^>]+>/g, '')
      .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'")
      .replace(/[ \t]+/g, ' ').replace(/\n /g, '\n').replace(/\n{3,}/g, '\n\n').trim();
  } catch (e) { return 'Conditions générales de vente : ' + SITE_URL + '/cgv'; }
}

/* ---------- Pass ---------- */
const passInfo = (p) => ({
  pass: p.id, created: p.created, expires: p.expires, offres: p.offres.length, offresMax: PASS_OFFRES,
  restant: Math.max(0, PASS_CALLS - p.calls), retractable: Date.now() < p.created + RETRACT_DAYS * DAY_MS && !p.retracte,
});

async function createPassFromSession(s) {
  const again = Object.values(passes).find((p) => p.session === s.id); // deux activations simultanées
  if (again) return again;
  const created = s.created * 1000;
  const email = (s.customer_details && s.customer_details.email) || s.customer_email || '';
  const p = {
    id: 'pmj_' + crypto.randomBytes(16).toString('hex'), session: s.id, pi: s.payment_intent || null,
    email: emailKey(email), created, expires: created + PASS_DAYS * DAY_MS,
    offres: [], calls: 0, montant: s.amount_total || 0, retracte: null,
  };
  passes[p.id] = p; savePasses();
  console.log(`${new Date().toISOString()} evenement=pass_active montant=${p.montant}`);
  compter(p.montant > 0 ? 'pass_paye' : 'pass_offert');
  if (email) {
    const text = [
      'Bonjour,', '', 'Merci pour votre achat. Voici la confirmation de votre commande.', '',
      'Produit : Pass PrepMyJob 30 jours',
      `Prix payé : ${euros(p.montant)} TTC (TVA non applicable, art. 293 B du CGI)`,
      `Date de la commande : ${dateHeureFr(created)} (heure de Paris)`,
      `Accès : jusqu'au ${dateFr(p.expires)}, pour ${PASS_OFFRES} offres d'emploi au maximum`,
      `Référence : ${s.id.slice(-12)}`, '',
      'VOTRE DEMANDE D\'ACCÈS IMMÉDIAT', 'Avant de payer, vous avez coché la case suivante :', `« ${CONSENT_TEXT} »`, '',
      'RÉTRACTATION',
      `Vous pouvez vous rétracter jusqu'au ${dateFr(created + RETRACT_DAYS * DAY_MS)} depuis la page ${SITE_URL}/retractation (« Renoncer au contrat ici ») ou en écrivant à ${SMTP_USER}.`,
      `Chaque offre d'emploi déjà préparée est due (1/${PASS_OFFRES} du prix) ; le reste vous est remboursé.`, '',
      'RETROUVER VOTRE PASS SUR UN AUTRE APPAREIL',
      `Sur ${SITE_URL}/app, touchez « Vous avez déjà un pass ? » et saisissez cette adresse e-mail.`, '',
      'Les conditions générales de vente en vigueur lors de votre commande figurent ci-dessous.', '',
      'Cyril CRETIN — PrepMyJob (entrepreneur individuel, SIREN 825 243 439)', SMTP_USER, '',
      '──────────', cgvText(),
    ].join('\n');
    sendMail(email, 'Votre pass PrepMyJob : confirmation de commande', text)
      .catch((e) => console.log(`${new Date().toISOString()} email_confirmation erreur=${e.message}`));
  }
  return p;
}

/** Compte un appel gratuit (IP + plafond global du jour). Renvoie le message de refus, ou null si c'est accepté. */
function quotaGratuit(ipKey) {
  const used = perIp.get(ipKey) || 0;
  if (used >= PER_IP_DAY) return 'Limite quotidienne atteinte. Réessaie demain.';
  if (globalCount >= GLOBAL_DAY) return 'Le service est très sollicité aujourd’hui. Réessaie demain.';
  perIp.set(ipKey, used + 1); globalCount += 1;
  return null;
}

/** Appel au modèle (consignes fixes). Renvoie le texte de la réponse, ou lève une erreur. */
async function claude(system, content, maxTokens) {
  const r = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'x-api-key': KEY, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
    body: JSON.stringify({ model: MODEL, max_tokens: maxTokens, system, messages: [{ role: 'user', content }] }),
    signal: AbortSignal.timeout(110000),
  });
  const data = await r.json();
  if (!r.ok) throw new Error('ia_' + r.status);
  return (data.content && data.content[0] && data.content[0].text) || '';
}

/* ---------- Lecture d'une annonce à partir de son lien ---------- */
function ipInterne(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31)
      || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  const v = String(ip).toLowerCase();
  if (v.startsWith('::ffff:')) return ipInterne(v.slice(7));
  return v === '::' || v === '::1' || v.startsWith('fc') || v.startsWith('fd') || v.startsWith('fe8') || v.startsWith('fe9') || v.startsWith('fea') || v.startsWith('feb');
}
// Résolution contrôlée au moment même de la connexion : le lien ne peut pas viser le serveur ni un réseau interne
function lookupPublic(host, opts, cb) {
  if (typeof opts === 'function') { cb = opts; opts = {}; }
  dns.lookup(host, { all: true }, (err, addrs) => {
    if (err) return cb(err);
    if (!addrs.length || addrs.some((a) => ipInterne(a.address))) return cb(new Error('adresse_interdite'));
    if (opts && opts.all) return cb(null, addrs);
    cb(null, addrs[0].address, addrs[0].family);
  });
}
function lirePage(lien, sauts = 0) {
  return new Promise((resolve, reject) => {
    let url;
    try { url = new URL(lien); } catch (e) { return reject(new Error('lien_invalide')); }
    if (!/^https?:$/.test(url.protocol) || (url.port && !['80', '443'].includes(url.port)) || url.username || url.password) return reject(new Error('lien_invalide'));
    // Une adresse IP écrite en clair ne passe pas par la résolution DNS : contrôle direct
    const hoteIp = url.hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(hoteIp) && ipInterne(hoteIp)) return reject(new Error('adresse_interdite'));
    const req = (url.protocol === 'https:' ? https : http).get(url, {
      lookup: lookupPublic, timeout: 10000,
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; PrepMyJob/1.0; +https://prepmyjob.com/aide)', Accept: 'text/html,application/xhtml+xml', 'Accept-Language': 'fr-FR,fr;q=0.9', 'Accept-Encoding': 'gzip, deflate, br' },
    }, (r) => {
      if (r.statusCode >= 300 && r.statusCode < 400 && r.headers.location) {
        r.resume();
        if (sauts >= 4) return reject(new Error('trop_de_redirections'));
        return resolve(lirePage(new URL(r.headers.location, url).href, sauts + 1));
      }
      if (r.statusCode !== 200) { r.resume(); return reject(Object.assign(new Error('http_' + r.statusCode), { status: r.statusCode })); }
      const enc = String(r.headers['content-encoding'] || '').toLowerCase();
      const flux = enc === 'gzip' ? r.pipe(zlib.createGunzip()) : enc === 'br' ? r.pipe(zlib.createBrotliDecompress()) : enc === 'deflate' ? r.pipe(zlib.createInflate()) : r;
      let taille = 0; const morceaux = [];
      flux.on('data', (c) => { taille += c.length; if (taille > 4 * 1024 * 1024) { req.destroy(); reject(new Error('page_trop_lourde')); } else morceaux.push(c); });
      flux.on('end', () => resolve(Buffer.concat(morceaux).toString('utf8')));
      flux.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error('delai')));
    req.on('error', reject);
  });
}
const entites = (s) => String(s || '').replace(/&nbsp;/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
  .replace(/&#39;|&apos;/g, "'").replace(/&#(\d+);/g, (m, n) => String.fromCodePoint(+n)).replace(/&#x([0-9a-f]+);/gi, (m, n) => String.fromCodePoint(parseInt(n, 16))).replace(/&amp;/g, '&');
const texteDeHtml = (h) => entites(String(h || '').replace(/<(script|style|noscript|svg)[\s\S]*?<\/\1>/gi, ' ')
  .replace(/<br\s*\/?>|<\/(p|li|h\d|div|tr|ul|ol)>/gi, '\n').replace(/<li[^>]*>/gi, '- ').replace(/<[^>]+>/g, ' '))
  .replace(/[ \t ]+/g, ' ').replace(/ *\n */g, '\n').replace(/\n{3,}/g, '\n\n').trim();
// La plupart des sites d'emploi décrivent l'annonce en données structurées (schema.org JobPosting)
function annonceStructuree(html) {
  for (const m of html.matchAll(/<script[^>]*application\/ld\+json[^>]*>([\s\S]*?)<\/script>/gi)) {
    let data; try { data = JSON.parse(m[1].trim()); } catch (e) { continue; }
    const items = [].concat(data).flatMap((x) => (x && x['@graph']) ? x['@graph'] : [x]);
    const jp = items.find((x) => x && [].concat(x['@type']).includes('JobPosting'));
    if (!jp) continue;
    const nom = (o) => (typeof o === 'string' ? o : o && typeof o.name === 'string' ? o.name : '');
    const lieux = [].concat(jp.jobLocation || []).map((l) => l && l.address && [l.address.addressLocality, l.address.postalCode].filter((v) => typeof v === 'string').join(' ')).filter(Boolean);
    const texte = [
      typeof jp.title === 'string' ? jp.title : '',
      nom(jp.hiringOrganization) && 'Entreprise : ' + nom(jp.hiringOrganization),
      lieux.length ? 'Lieu : ' + lieux.join(', ') : '',
      [].concat(jp.employmentType || []).filter((v) => typeof v === 'string').length ? 'Contrat : ' + [].concat(jp.employmentType).join(', ') : '',
      '', texteDeHtml(texteDeHtml(jp.description)),
    ].filter((l, i) => l || i === 4).join('\n').trim();
    return { titre: typeof jp.title === 'string' ? jp.title : '', texte };
  }
  return null;
}
const MSG_LIEN_BLOQUE = "Ce site ne laisse pas lire l'annonce complète (c'est le cas d'Indeed ou de France Travail). Faites une capture d'écran de l'annonce et déposez-la dans « L'offre d'emploi ».";

async function handleLien(req, res, d) {
  const lien = typeof d.url === 'string' ? d.url.trim() : '';
  if (!lien || lien.length > 2000) return fail(res, 400, 'Lien invalide.');
  const refus = quotaGratuit(ipKeyOf(req));
  if (refus) return fail(res, 429, refus);
  let hote = '?';
  try { hote = new URL(lien).hostname; } catch (e) { return fail(res, 400, 'Lien invalide.'); }
  let html;
  try { html = await lirePage(lien); }
  catch (e) {
    console.log(`${new Date().toISOString()} lien site=${hote} erreur=${e.message}`);
    return fail(res, 422, e.message === 'lien_invalide' || e.message === 'adresse_interdite' ? 'Lien invalide.' : MSG_LIEN_BLOQUE, 'lien_bloque');
  }
  let a = annonceStructuree(html), source = 'structure';
  if (!a || a.texte.length < 200) {
    // Pas de données structurées : l'IA isole le texte de l'annonce dans le texte brut de la page
    const brut = texteDeHtml(html).slice(0, 25000);
    let t = '';
    if (KEY && brut.length > 200) {
      try {
        t = (await claude("Tu reçois le texte brut d'une page web. Si elle contient une offre d'emploi AVEC sa description (missions ou profil recherché), recopie uniquement le texte de l'offre (intitulé, entreprise, lieu, contrat, missions, profil, conditions), fidèlement, sans rien inventer ni résumer, en texte brut sans aucune mise en forme Markdown. Si la page ne contient pas d'offre, ou seulement l'intitulé et le lieu sans les missions ni le profil, réponds exactement : AUCUNE_OFFRE", brut, 2500)).trim()
          .replace(/\*\*([^*\n]+)\*\*/g, '$1').replace(/__([^_\n]+)__/g, '$1').replace(/^#{1,6}\s+/gm, '').replace(/^\s*-{3,}\s*$/gm, '').replace(/\*\*/g, '').trim();
      } catch (e) { t = ''; }
    }
    // Une annonce réduite à l'intitulé et au lieu donnerait une mauvaise analyse : on propose la capture d'écran
    if (!t || t.includes('AUCUNE_OFFRE') || t.length < 400) {
      console.log(`${new Date().toISOString()} lien site=${hote} resultat=aucune_offre`);
      return fail(res, 422, MSG_LIEN_BLOQUE, 'lien_bloque');
    }
    a = { titre: t.split('\n')[0].slice(0, 120), texte: t }; source = 'ia';
  }
  console.log(`${new Date().toISOString()} lien site=${hote} source=${source}`);
  return send(res, 200, { titre: a.titre, texte: a.texte.slice(0, 30000), source });
}

/* ---------- Routes ---------- */
async function handleAI(req, res, d) {
  const step = STEPS[d.step];
  if (!step) return fail(res, 400, 'Requête invalide.');
  if (!KEY) return fail(res, 503, 'Service momentanément indisponible.');
  const built = step.build(d);
  if (!built) return fail(res, 400, 'Requête invalide.');

  let p = null, newOffre = null;
  const ipKey = ipKeyOf(req);
  if (step.paid) {
    p = getPass(req.headers['x-pass']);
    if (!p) return fail(res, 402, 'Cette étape fait partie du pass PrepMyJob.', 'pass_required');
    if (p.retracte) return fail(res, 402, 'Ce pass a fait l\'objet d\'une rétractation.', 'pass_required');
    if (p.expires < Date.now()) return fail(res, 402, 'Votre pass a expiré.', 'pass_expired');
    if (p.calls >= PASS_CALLS) return fail(res, 402, `Votre pass a atteint sa limite de ${PASS_CALLS} générations.`, 'pass_limit');
    if (step.offre) {
      const k = offreKey(d.offre);
      if (!p.offres.includes(k)) {
        if (p.offres.length >= PASS_OFFRES) return fail(res, 402, `Votre pass couvre ${PASS_OFFRES} offres d'emploi : elles sont toutes utilisées.`, 'pass_limit');
        newOffre = k; p.offres.push(k);
      }
    }
    p.calls += 1; savePasses();
  } else {
    const refus = quotaGratuit(ipKey);
    if (refus) return fail(res, 429, refus);
  }
  const refund = () => { if (p) { p.calls -= 1; if (newOffre) p.offres = p.offres.filter((k) => k !== newOffre); savePasses(); } };

  const debut = Date.now();
  const demander = (b, max, delai) => fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'x-api-key': KEY, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
    body: JSON.stringify({ model: MODEL, max_tokens: max, messages: [{ role: 'user', content: b.content }], ...(b.system ? { system: b.system } : {}) }),
    signal: AbortSignal.timeout(delai),
  });
  try {
    const r = await demander(built, step.max, 110000);
    const data = await r.json();
    console.log(`${new Date().toISOString()} ia etape=${d.step} status=${r.status} ip=${ipKey} ${p ? 'pass' : 'gratuit global=' + globalCount}`);
    if (r.status === 401) IA_OK = false;
    if (!r.ok) { refund(); return send(res, r.status === 401 || r.status === 403 ? 502 : r.status, { error: { type: 'upstream_error', message: (data && data.error && data.error.message) || 'Erreur du moteur IA.' } }); }
    if (d.step === 'questions' ? d.lot === 0 : d.step !== 'ocr') compter({ analyse: 'analyse', questions: 'questions', eval: 'simulation', lettre: 'lettre', ecarts: 'ecarts', verif: 'verif', remarques: 'remarques' }[d.step]);
    if (d.step === 'lettre') {
      // Le total reste sous les 120 s de nginx ; s'il reste trop peu de temps, pas de relecture.
      const reste = 110000 - (Date.now() - debut);
      const avant = Array.isArray(data.content) ? data.content.filter((c) => c.type === 'text').map((c) => c.text).join('').trim() : '';
      let relue = null;
      if (avant && reste > 15000) {
        try {
          const r2 = await demander(relectureLettre(d, avant), 4000, Math.min(reste, 60000));
          const d2 = await r2.json();
          if (r2.ok) relue = lettreRelue(d2, avant);
          console.log(`${new Date().toISOString()} relecture status=${r2.status} ${relue ? 'ok' : 'ignorée'}`);
        } catch (e) { console.log(`${new Date().toISOString()} relecture erreur=${e && e.name}`); }
      }
      if (relue) data.content = [{ type: 'text', text: relue }];
      data.relue = Boolean(relue);
    }
    return send(res, 200, data);
  } catch (e) {
    refund();
    console.log(`${new Date().toISOString()} ia erreur=${e && e.name}`);
    return fail(res, 504, 'Le moteur IA ne répond pas. Réessaie dans un instant.');
  }
}

async function handleCheckout(req, res, d) {
  if (!STRIPE_KEY) return fail(res, 503, 'Le paiement n’est pas encore ouvert. Réessayez bientôt.');
  const email = typeof d.email === 'string' ? d.email.trim() : '';
  if (!EMAIL_RE.test(email) || email.length > 200) return fail(res, 400, 'Adresse e-mail invalide.');
  if (d.consent !== true) return fail(res, 400, 'Cochez la case des conditions de vente pour continuer.');
  if (!limitAccount(req)) return fail(res, 429, 'Trop de tentatives aujourd’hui. Réessayez demain.');
  const now = new Date();
  const s = await stripe('POST', 'checkout/sessions', {
    mode: 'payment', locale: 'fr', customer_email: email,
    'line_items[0][quantity]': '1',
    'line_items[0][price_data][currency]': 'eur',
    'line_items[0][price_data][unit_amount]': String(PASS_PRICE_CENTS),
    'line_items[0][price_data][product_data][name]': 'Pass PrepMyJob 30 jours',
    'line_items[0][price_data][product_data][description]': `Jusqu'à ${PASS_OFFRES} offres d'emploi : questions et réponses types, remarques du recruteur sur le CV, plan pour combler les écarts, simulation notée, lettre de motivation. Paiement unique, sans abonnement.`,
    'payment_intent_data[receipt_email]': email,
    'payment_intent_data[description]': `Pass PrepMyJob 30 jours (accès immédiat demandé, CGV du ${dateFr(Date.parse(CGV_VERSION))})`,
    // Facture envoyée par Stripe après paiement (réglage Stripe « Paiements réussis » activé)
    'invoice_creation[enabled]': 'true',
    'invoice_creation[invoice_data][description]': `Pass PrepMyJob 30 jours, ${PASS_OFFRES} offres d'emploi au maximum. Accès immédiat demandé par le client. Rétractation : ${SITE_URL}/retractation`,
    'invoice_creation[invoice_data][footer]': 'TVA non applicable, art. 293 B du CGI. Cyril CRETIN, entrepreneur individuel, SIREN 825 243 439.',
    'invoice_creation[invoice_data][metadata][produit]': 'pass30',
    'metadata[produit]': 'pass30', 'metadata[cgv]': CGV_VERSION,
    'metadata[consentement_le]': now.toISOString(), 'metadata[consentement]': CONSENT_TEXT,
    allow_promotion_codes: 'true',
    // « Managed Payments » (activé par défaut sur le compte réel) ferait de Stripe le vendeur légal (+3,5 %, TVA facturée) :
    // le vendeur reste Cyril CRETIN, en franchise de TVA, comme l'indiquent les CGV.
    'managed_payments[enabled]': 'false',
    success_url: SITE_URL + '/app?pass={CHECKOUT_SESSION_ID}',
    cancel_url: SITE_URL + '/app?paiement=annule',
  });
  console.log(`${now.toISOString()} evenement=paiement_ouvert`);
  compter('paiement_ouvert');
  return send(res, 200, { url: s.url });
}

async function handleActivate(req, res, d) {
  const sid = typeof d.session_id === 'string' ? d.session_id : '';
  if (!/^cs_(test|live)_[A-Za-z0-9]{10,250}$/.test(sid)) return fail(res, 400, 'Lien de paiement invalide.');
  const existing = Object.values(passes).find((p) => p.session === sid);
  if (existing) return send(res, 200, passInfo(existing));
  if (!STRIPE_KEY) return fail(res, 503, 'Le paiement n’est pas encore ouvert.');
  if (!limitAccount(req)) return fail(res, 429, 'Trop de tentatives aujourd’hui. Réessayez demain.');
  const s = await stripe('GET', 'checkout/sessions/' + sid);
  if (!sessionPaid(s)) return fail(res, 402, 'Paiement non confirmé.', 'pass_required');
  return send(res, 200, passInfo(await createPassFromSession(s)));
}

// Retrouver son pass avec l'e-mail du paiement (autre appareil, ou retour sur le site jamais terminé)
async function handleRecover(req, res, d) {
  const email = typeof d.email === 'string' ? d.email.trim() : '';
  if (!EMAIL_RE.test(email) || email.length > 200) return fail(res, 400, 'Adresse e-mail invalide.');
  if (!limitAccount(req)) return fail(res, 429, 'Trop de tentatives aujourd’hui. Réessayez demain.');
  const k = emailKey(email), now = Date.now();
  let p = Object.values(passes).filter((x) => x.email === k && x.expires > now && !x.retracte).sort((a, b) => b.expires - a.expires)[0];
  if (!p && STRIPE_KEY) {
    const list = await stripe('GET', 'checkout/sessions', { 'customer_details[email]': email, status: 'complete', limit: '10' });
    const s = (list.data || []).filter((x) => sessionPaid(x) && x.created * 1000 + PASS_DAYS * DAY_MS > now
      && !Object.values(passes).some((q) => q.session === x.id && q.retracte)).sort((a, b) => b.created - a.created)[0];
    if (s) p = await createPassFromSession(s);
  }
  if (!p) return fail(res, 404, 'Aucun pass actif pour cette adresse e-mail.');
  return send(res, 200, passInfo(p));
}

async function handleStatus(req, res) {
  const p = getPass(req.headers['x-pass']);
  if (!p || p.retracte || p.expires < Date.now()) return fail(res, 404, 'Pass introuvable ou expiré.', 'pass_required');
  return send(res, 200, passInfo(p));
}

// Fonctionnalité de rétractation (« Renoncer au contrat ici ») : enregistrement, remboursement, accusé de réception
async function handleRetract(req, res, d) {
  const nom = str(d.nom, 120, 2), email = typeof d.email === 'string' ? d.email.trim() : '';
  const ref = d.reference ? str(d.reference, 120) : '';
  const ar = typeof d.email_ar === 'string' && d.email_ar.trim() ? d.email_ar.trim() : email;
  if (!nom || !EMAIL_RE.test(email) || !EMAIL_RE.test(ar) || ref === null || d.confirm !== true) return fail(res, 400, 'Merci de remplir votre nom et l’e-mail utilisé pour le paiement.');
  if (!limitAccount(req)) return fail(res, 429, 'Trop de tentatives aujourd’hui. Écrivez-nous à ' + SMTP_USER + '.');
  const at = Date.now(), k = emailKey(email);
  const p = Object.values(passes).filter((x) => x.email === k && !x.retracte && at < x.created + RETRACT_DAYS * DAY_MS).sort((a, b) => b.created - a.created)[0];
  let issue;
  if (p) {
    const due = Math.round(p.montant * Math.min(p.offres.length, PASS_OFFRES) / PASS_OFFRES);
    const amount = Math.max(0, p.montant - due);
    p.retracte = new Date(at).toISOString(); savePasses();
    let refunded = amount === 0;
    if (amount > 0 && p.pi && STRIPE_KEY) {
      try { await stripe('POST', 'refunds', { payment_intent: p.pi, amount: String(amount), reason: 'requested_by_customer' }, 'retractation-' + p.id); refunded = true; }
      catch (e) { console.log(`${new Date().toISOString()} remboursement erreur=${e.message}`); }
    }
    issue = p.montant === 0
      ? "Votre pass avait été obtenu sans paiement (code promotionnel) : il n'y a rien à rembourser. Votre pass est désactivé."
      : amount === 0
      ? `Les ${PASS_OFFRES} offres d'emploi du pass ayant été préparées, le montant payé correspond au service fourni : aucun remboursement n'est dû (CGV, article 7). Votre pass est désactivé.`
      : `Remboursement : ${euros(amount)} sur le moyen de paiement utilisé (${p.offres.length} offre(s) préparée(s) sur ${PASS_OFFRES}, CGV article 7). `
        + (refunded ? 'Il a été lancé aujourd’hui ; selon votre banque, il apparaît sous 5 à 10 jours.' : 'Il sera effectué dans les 14 jours au plus tard.') + ' Votre pass est désactivé.';
    console.log(`${new Date().toISOString()} evenement=retractation montant_rembourse=${amount} automatique=${refunded}`);
  } else {
    issue = 'Nous n’avons pas retrouvé automatiquement d’achat de moins de 14 jours avec cette adresse e-mail. Nous examinons votre demande et revenons vers vous par e-mail.';
    console.log(`${new Date().toISOString()} evenement=retractation_a_verifier`);
  }
  const quand = dateHeureFr(at);
  const list = readJson(RETRACT_FILE, []).filter((x) => Date.parse(x.le) > at - 5 * 365 * DAY_MS); // gardées 5 ans
  list.push({ le: new Date(at).toISOString(), nom, email, reference: ref, email_ar: ar, pass: p ? p.id : null, issue });
  writeJson(RETRACT_FILE, list);
  const text = [
    `Bonjour ${nom},`, '',
    `Nous avons bien reçu votre déclaration de rétractation, envoyée le ${quand} (heure de Paris).`, '',
    'Contenu de votre déclaration :',
    `- Nom : ${nom}`, '- Contrat : Pass PrepMyJob 30 jours',
    `- E-mail utilisé pour l'achat : ${email}`, `- Référence indiquée : ${ref || '(aucune)'}`,
    `- E-mail pour cet accusé de réception : ${ar}`, '', issue, '',
    'Cyril CRETIN — PrepMyJob', SMTP_USER,
  ].join('\n');
  let envoye = false;
  try { envoye = await sendMail(ar, 'Accusé de réception de votre rétractation — PrepMyJob', text, SMTP_USER); }
  catch (e) { console.log(`${new Date().toISOString()} email_retractation erreur=${e.message}`); }
  return send(res, 200, { ok: true, le: quand, issue, email_envoye: envoye });
}

/** Visite d'une page, ouverture de l'appli ou de la fenêtre de paiement (envoyé par navigator.sendBeacon). */
async function handleEv(req, res, d) {
  const ua = String(req.headers['user-agent'] || '');
  const k = ipKeyOf(req), n = perIpEv.get(k) || 0;
  if (CLIENT_EVENTS.has(d.e) && ua && !BOT_RE.test(ua) && n < 200) {
    perIpEv.set(k, n + 1);
    const p = typeof d.p === 'string' && /^\/[a-z0-9\-/]{0,80}$/.test(d.p) ? (d.p.replace(/\/+$/, '') || '/') : null;
    const entree = d.e === 'visite' || d.e === 'appli';
    compter(d.e, entree ? p : null, entree ? sourceDe(d.r, d.u) : null);
  }
  res.writeHead(204, { 'Cache-Control': 'no-store' });
  res.end();
}

function pageStats() {
  const jours = Object.keys(stats).sort().reverse();
  const total = (n, champ) => {
    const out = {};
    const debut = new Date(Date.now() - (n - 1) * DAY_MS).toLocaleDateString('sv-SE', { timeZone: 'Europe/Paris' }); // jours calendaires
    for (const j of jours.filter((x) => x >= debut)) for (const [k, v] of Object.entries(stats[j][champ] || {})) out[k] = (out[k] || 0) + v;
    return out;
  };
  const e = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const LABELS = { visite: 'Pages vues (hors appli)', appli: 'Appli ouverte', analyse: 'Analyses gratuites', paiement_vu: 'Fenêtre de paiement vue',
    paiement_ouvert: 'Paiement Stripe ouvert', pass_paye: 'Pass payés', pass_offert: 'Pass offerts (code promo)', questions: 'Questions générées',
    simulation: 'Réponses notées', lettre: 'Lettres générées', ecarts: 'Plans des écarts', verif: 'Plans vérifiés (option)', remarques: 'Remarques sur le CV (pass)', exemple: 'Exemple ouvert' };
  const TUNNEL = ['appli', 'analyse', 'paiement_vu', 'paiement_ouvert', 'pass_paye'];
  const bloc = (n, titre) => {
    const ev = total(n, 'ev'), src = total(n, 'src'), pages = total(n, 'pages');
    const max = Math.max(1, ...TUNNEL.map((k) => ev[k] || 0));
    const pct = (a, b) => (b ? Math.round((a / b) * 1000) / 10 + ' %' : '–');
    const tunnel = TUNNEL.map((k, i) => `<div class="r"><span>${LABELS[k]}</span><b>${ev[k] || 0}</b>${i ? `<small>${pct(ev[k] || 0, ev[TUNNEL[i - 1]] || 0)} de l'étape d'avant</small>` : ''}</div><div class="bar"><i style="width:${Math.round(((ev[k] || 0) / max) * 100)}%"></i></div>`).join('');
    const autres = ['visite', 'exemple', 'pass_offert', 'questions', 'remarques', 'ecarts', 'verif', 'simulation', 'lettre'].map((k) => `<div class="r"><span>${LABELS[k]}</span><b>${ev[k] || 0}</b></div>`).join('');
    const liste = (o, max) => Object.entries(o).sort((a, b) => b[1] - a[1]).slice(0, max).map(([k, v]) => `<div class="r"><span>${e(k)}</span><b>${v}</b></div>`).join('') || '<p class="m">Rien pour l’instant.</p>';
    const ca = (ev.pass_paye || 0) * PASS_PRICE_CENTS / 100;
    return `<section><h2>${titre}</h2><p class="ca">${ev.pass_paye || 0} pass payés · ${ca.toFixed(0)} € encaissés (hors remboursements)</p>
      <h3>Tunnel</h3>${tunnel}<h3>Autres compteurs</h3>${autres}<h3>D’où viennent les visiteurs</h3>${liste(src, 12)}<h3>Pages les plus vues</h3>${liste(pages, 10)}</section>`;
  };
  const parJour = jours.slice(0, 14).map((j) => { const v = stats[j].ev; return `<tr><td>${j.slice(5).split('-').reverse().join('/')}</td><td>${(v.visite || 0) + (v.appli || 0)}</td><td>${v.analyse || 0}</td><td>${v.paiement_ouvert || 0}</td><td>${v.pass_paye || 0}</td></tr>`; }).join('');
  return `<!DOCTYPE html><html lang="fr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Statistiques PrepMyJob</title>
<style>body{font-family:system-ui,sans-serif;background:#14151a;color:#eef0f4;margin:0;padding:16px;line-height:1.5}main{max-width:560px;margin:0 auto}h1{font-size:20px}h2{font-size:17px;margin:26px 0 4px}h3{font-size:13px;color:#9a9ba7;margin:16px 0 6px;font-weight:600}.ca{color:#e7c065;margin:0 0 6px}.r{display:flex;justify-content:space-between;gap:8px;font-size:14px;padding:3px 0;flex-wrap:wrap}.r small{width:100%;color:#9a9ba7;font-size:12px}.bar{height:6px;background:#24262f;border-radius:3px;margin:0 0 8px}.bar i{display:block;height:6px;background:#4cba84;border-radius:3px}section{border-top:1px solid #2c2e3a}.m{color:#9a9ba7;font-size:13px}table{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:5px 4px;border-bottom:1px solid #24262f;text-align:right}td:first-child,th:first-child{text-align:left}</style></head>
<body><main><h1>Statistiques PrepMyJob</h1><p class="m">Compteurs anonymes, sans cookie. Mis à jour en direct ; ${jours.length ? 'depuis le ' + e(jours[jours.length - 1].split('-').reverse().join('/')) : 'aucune donnée pour l’instant'}. Heure de Paris.</p>
${bloc(1, "Aujourd'hui")}${bloc(7, '7 derniers jours')}${bloc(30, '30 derniers jours')}
<section><h2>14 derniers jours</h2><table><tr><th>Jour</th><th>Visites</th><th>Analyses</th><th>Paiements ouverts</th><th>Pass payés</th></tr>${parJour}</table></section></main></body></html>`;
}

const ROUTES = {
  '/api/ai': handleAI, '/api/checkout': handleCheckout, '/api/pass/activate': handleActivate,
  '/api/pass/recover': handleRecover, '/api/pass/status': handleStatus, '/api/retractation': handleRetract,
  '/api/offre-lien': handleLien, '/api/ev': handleEv,
};

const server = http.createServer(async (req, res) => {
  const url = (req.url || '').split('?')[0];

  if (req.method === 'GET' && url === '/api/health') return send(res, 200, { ok: true, configured: Boolean(KEY), ia: IA_OK, paiement: Boolean(STRIPE_KEY), email: MAIL_OK, day, globalCount });
  if (req.method === 'GET' && url === '/api/stats') {
    const k = new URLSearchParams((req.url || '').split('?')[1] || '').get('k') || '';
    const ok = k.length === STATS_KEY.length && crypto.timingSafeEqual(Buffer.from(k), Buffer.from(STATS_KEY));
    if (!ok) return fail(res, 404, 'Introuvable.');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex' });
    return res.end(pageStats());
  }
  const route = ROUTES[url];
  if (!route) return fail(res, 404, 'Introuvable.');
  if (req.method !== 'POST') return fail(res, 405, 'Méthode non autorisée.');
  if (!originAllowed(req)) return fail(res, 403, 'Origine non autorisée.');

  rollDay();
  let parsed;
  try { parsed = JSON.parse(await readBody(req)); }
  catch (e) { return fail(res, e && e.code === 413 ? 413 : 400, e && e.code === 413 ? 'Fichier trop volumineux.' : 'Requête invalide.'); }
  if (!parsed || typeof parsed !== 'object') return fail(res, 400, 'Requête invalide.');
  try { return await route(req, res, parsed); }
  catch (e) {
    console.log(`${new Date().toISOString()} ${url} erreur=${e && e.message}`);
    return fail(res, 502, url === '/api/ai' ? 'Erreur du moteur IA.' : 'Le paiement est momentanément indisponible. Réessayez dans un instant.');
  }
});

server.listen(PORT, HOST, () => {
  console.log(`PrepMyJob relais prêt sur ${HOST}:${PORT} (modèle ${MODEL}, clé ${KEY ? 'présente' : 'ABSENTE'}, paiement ${STRIPE_KEY ? (STRIPE_KEY.startsWith('sk_live') || STRIPE_KEY.startsWith('rk_live') ? 'RÉEL' : 'TEST') : 'fermé'})`);
  verifierIA();
  // Vérifie la connexion à la boîte e-mail au démarrage (sans rien envoyer) : visible dans /api/health
  if (SMTP_PASS) smtp([...smtpLogin(), ['QUIT', 221]]).then(() => { MAIL_OK = true; console.log('E-mail : connexion SMTP OK'); })
    .catch((e) => console.log(`E-mail : connexion SMTP en échec (${e.message})`));
  else console.log('E-mail : SMTP non configuré (les e-mails sont rangés dans data/outbox)');
});
