// Accessibility audit with axe-core in a simulated browser (colour contrast needs a real browser and is checked separately).
// Usage: node a11y.js BASE_URL [ACCOUNTS_URL]
const { JSDOM } = require("jsdom");
const axeSource = require("fs").readFileSync(require.resolve("axe-core/axe.min.js"), "utf8");
const BASE = process.argv[2].replace(/\/$/, ""), ACCOUNTS = (process.argv[3] || "").replace(/\/$/, "");
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
async function page(base, path = "/") {
  const url = base + path, html = await (await fetch(url)).text();
  const dom = new JSDOM(html, { runScripts: "dangerously", url, beforeParse(w) { w.fetch = (x, o) => fetch(new URL(x, url), o); } });
  await wait(900);
  return { d: dom.window.document, w: dom.window };
}
async function go(p, mode, text) {
  p.d.querySelector(`[data-mode=${mode}]`).click();
  p.d.getElementById("q").value = text;
  p.d.getElementById("f").dispatchEvent(new p.w.Event("submit", { cancelable: true }));
  await wait(900);
}
async function audit(name, p) {
  p.w.eval(axeSource);
  const r = await p.w.axe.run(p.d, OPTIONS);
  console.log(`${r.violations.length ? "FAIL" : "PASS"}  ${name}: ${r.violations.length} violation(s), ${r.passes.length} rules passed`);
  for (const v of r.violations) { failed++; console.log(`   - ${v.id} (${v.impact}): ${v.help} [${v.nodes.length} element(s)] e.g. ${v.nodes[0].html.slice(0, 110)}`); }
}
const OPTIONS = { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"] }, rules: { "color-contrast": { enabled: false } } };
(async () => {
  const bad = new JSDOM('<!doctype html><html lang="en"><title>t</title><body><img src="x.png"><button></button></body>', { runScripts: "dangerously" });
  bad.window.eval(axeSource);
  const known = await bad.window.axe.run(bad.window.document, OPTIONS);
  if (known.violations.length < 2) { console.log("FAIL  harness self-check: axe did not detect known problems"); process.exit(1); }
  console.log(`PASS  harness self-check: detects known problems (${known.violations.map((v) => v.id).join(", ")})`);
  let p = await page(BASE); await audit("home", p);
  await go(p, "ask", "Which groups use Mimikatz?"); await audit("Ask results", p);
  p = await page(BASE); p.d.getElementById("env").open = true; await go(p, "plan", "APT29"); await audit("Defend results with My environment open", p);
  p = await page(BASE); await go(p, "match", "T1566.001 T1059.001"); await audit("Match results", p);
  p = await page(BASE); await go(p, "detect", "T1059.001"); await audit("Detect results", p);
  p = await page(BASE); await go(p, "new", "microsoft"); await audit("What's new results", p);
  p = await page(BASE); await go(p, "ask", "Which groups use Mimikats?"); await audit("typo suggestions", p);
  if (ACCOUNTS) { p = await page(ACCOUNTS, "/?m=alerts"); await audit("My alerts sign-in form", p); }
  console.log(failed ? `\n${failed} violation(s)` : "\nno violations found");
  process.exit(failed ? 1 : 0);
})();
