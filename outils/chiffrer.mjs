// Chiffre les pages du site (src/*.html) vers public/c/*.bin avec la clé SITE_KEY.
// Usage : SITE_KEY=... node outils/chiffrer.mjs                (chiffrer)
//         SITE_KEY=... node outils/chiffrer.mjs --dechiffrer   (recréer src/ depuis public/c/)
// Génère aussi public/__forms.html (squelette du formulaire RSVP pour Netlify Forms).
import { readFileSync, writeFileSync, mkdirSync, readdirSync } from "node:fs";
import { webcrypto as c } from "node:crypto";
const cle = process.env.SITE_KEY;
if (!cle) { console.error("SITE_KEY manquante"); process.exit(1); }
const k = await c.subtle.importKey("raw", Buffer.from(cle, "base64"), "AES-GCM", false, ["encrypt", "decrypt"]);
mkdirSync("public/c", { recursive: true }); mkdirSync("src", { recursive: true });
if (process.argv.includes("--dechiffrer")) {
  for (const f of readdirSync("public/c").filter(f => f.endsWith(".bin"))) {
    const b = readFileSync("public/c/" + f);
    const txt = await c.subtle.decrypt({ name: "AES-GCM", iv: b.subarray(0, 12) }, k, b.subarray(12));
    writeFileSync("src/" + f.replace(/\.bin$/, ".html"), Buffer.from(txt));
    console.log("src/" + f.replace(/\.bin$/, ".html"));
  }
} else {
  for (const f of readdirSync("src").filter(f => f.endsWith(".html"))) {
    const iv = c.getRandomValues(new Uint8Array(12));
    const ct = await c.subtle.encrypt({ name: "AES-GCM", iv }, k, readFileSync("src/" + f));
    writeFileSync("public/c/" + f.replace(/\.html$/, ".bin"), Buffer.concat([iv, Buffer.from(ct)]));
    console.log("public/c/" + f.replace(/\.html$/, ".bin"));
  }
  const page = readFileSync("src/index.html", "utf8");
  const form = page.match(/<form name="rsvp"[\s\S]*?<\/form>/)[0];
  writeFileSync("public/__forms.html", `<!doctype html><meta charset="utf-8"><title>forms</title><meta name="robots" content="noindex">\n${form}\n`);
  console.log("public/__forms.html");
}
