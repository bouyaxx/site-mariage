// Protection du site par mot de passe, côté serveur.
// Les pages sont stockées chiffrées (public/c/*.bin) et ne sont déchiffrées ici
// qu'après vérification du mot de passe. Clé et empreinte du mot de passe :
// variables d'environnement Netlify SITE_KEY et ACCES_HASH (jamais dans le code).
import type { Config, Context } from "@netlify/edge-functions";

const PAGES: Record<string, string> = { "/": "index", "/index.html": "index", "/liste": "liste", "/liste.html": "liste" };
const COOKIE = "jp_acces";
// Passer à true quand la liste de mariage est prête
const LISTE_OUVERTE = false;
const enc = new TextEncoder();
const b64 = (s: string) => Uint8Array.from(atob(s), (ch) => ch.charCodeAt(0));
const hex = (buf: ArrayBuffer) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

async function jeton(cle: string) {
  const k = await crypto.subtle.importKey("raw", b64(cle), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", k, enc.encode("acces-justine-pierre")));
}
function egal(a: string, b: string) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
function cheminSur(p: string) {
  return p.startsWith("/") && !p.startsWith("//") ? p : "/";
}
function lireCookie(req: Request, nom: string) {
  const m = (req.headers.get("cookie") || "").match(new RegExp("(?:^|;\\s*)" + nom + "=([^;]+)"));
  return m ? m[1] : "";
}

function pageAcces(suite: string, erreur: boolean) {
  const html = `<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>Justine &amp; Pierre</title>
<link href="https://fonts.googleapis.com/css2?family=Cormorant+Garamond:ital,wght@0,300;1,400&family=Jost:wght@300;400&display=swap" rel="stylesheet">
<style>*{box-sizing:border-box;margin:0}body{min-height:100vh;display:flex;align-items:center;justify-content:center;background:#F6F0E4;color:#363632;font-family:'Jost',system-ui,sans-serif;font-weight:300;padding:24px;text-align:center}
form{width:100%;max-width:340px}.m{font-family:'Cormorant Garamond',Georgia,serif;font-size:46px;letter-spacing:.08em}.m span{color:#E2552A;font-style:italic}
.d{color:#E2552A;letter-spacing:.3em;font-size:13px;margin:6px 0 34px}label{display:block;font-size:11.5px;letter-spacing:.2em;text-transform:uppercase;color:#6C6A61;margin-bottom:8px}
input{width:100%;border:0;border-bottom:1px solid #DCD0AE;background:transparent;font:inherit;font-size:17px;padding:10px 2px;text-align:center;letter-spacing:.2em;outline:none;margin-bottom:24px;border-radius:0}input:focus{border-color:#E2552A}
button{width:100%;background:#E2552A;color:#fff;border:0;padding:15px;font:inherit;font-size:12px;letter-spacing:.25em;text-transform:uppercase;cursor:pointer}button:hover{background:#363632}
.e{color:#E2552A;font-size:13px;min-height:20px;margin-top:14px}</style></head><body>
<form method="post" action="/__acces"><div class="m">J <span>&amp;</span> P</div><p class="d">10 · 07 · 2027</p>
<label for="mdp">Mot de passe</label><input id="mdp" name="mdp" type="password" autocomplete="current-password" required autofocus>
<input type="hidden" name="suite" value="${suite.replace(/[&"<>]/g, (ch) => "&#" + ch.charCodeAt(0) + ";")}"><button type="submit">Entrer</button>
<p class="e">${erreur ? "Mot de passe incorrect" : ""}</p></form></body></html>`;
  return new Response(html, {
    status: erreur ? 401 : 200,
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex" },
  });
}

export default async (req: Request, _context: Context) => {
  const url = new URL(req.url);
  const cle = Netlify.env.get("SITE_KEY");
  const empreinte = Netlify.env.get("ACCES_HASH");
  if (!cle || !empreinte) return new Response("Configuration manquante", { status: 500 });
  const attendu = await jeton(cle);

  // Envoi du mot de passe
  if (url.pathname === "/__acces") {
    if (req.method !== "POST") return Response.redirect(new URL("/", url), 303);
    const f = await req.formData();
    const mdp = String(f.get("mdp") || "").trim().toUpperCase();
    const suite = cheminSur(String(f.get("suite") || "/"));
    if (!egal(hex(await crypto.subtle.digest("SHA-256", enc.encode(mdp))), empreinte)) return pageAcces(suite, true);
    return new Response(null, {
      status: 303,
      headers: {
        location: suite,
        "set-cookie": `${COOKIE}=${attendu}; Path=/; Max-Age=31536000; HttpOnly; Secure; SameSite=Lax`,
        "cache-control": "no-store",
      },
    });
  }

  // Envois du formulaire RSVP (Netlify Forms) : on laisse passer
  if (req.method !== "GET" && req.method !== "HEAD") return;

  const page = PAGES[url.pathname];
  if (!page) return;
  if (page === "liste" && !LISTE_OUVERTE) return Response.redirect(new URL("/", url), 302);
  if (!egal(lireCookie(req, COOKIE), attendu)) return pageAcces(url.pathname + url.search, false);

  const r = await fetch(new URL(`/c/${page}.bin`, url));
  if (!r.ok) return new Response("Page introuvable", { status: 404 });
  const data = new Uint8Array(await r.arrayBuffer());
  const k = await crypto.subtle.importKey("raw", b64(cle), "AES-GCM", false, ["decrypt"]);
  const html = await crypto.subtle.decrypt({ name: "AES-GCM", iv: data.subarray(0, 12) }, k, data.subarray(12));
  return new Response(html, {
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "private, no-store", "x-robots-tag": "noindex" },
  });
};

export const config: Config = { path: ["/", "/index.html", "/liste", "/liste.html", "/__acces"] };
