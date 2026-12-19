// Browser-flow smoke test. Needs a running server with the real data loaded.
// Usage: cd tests/ui && npm ci && node flows.js http://localhost:8000
const { JSDOM } = require("jsdom");
const BASE = (process.argv[2] || "http://localhost:8000").replace(/\/$/, "");
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const check = (name, ok, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? " (" + detail + ")" : ""}`);
  if (!ok) failed++;
};
async function page(path = "/") {
  const url = BASE + path;
  const html = await (await fetch(url)).text();
  const dom = new JSDOM(html, { runScripts: "dangerously", url, beforeParse(w) { w.fetch = (x, o) => fetch(new URL(x, url), o); } });
  await wait(900);
  return { d: dom.window.document, w: dom.window };
}
async function ask(p, mode, text) {
  p.d.querySelector(`[data-mode=${mode}]`).click();
  p.d.getElementById("q").value = text;
  p.d.getElementById("f").dispatchEvent(new p.w.Event("submit", { cancelable: true }));
  await wait(900);
}
const heading = (d) => (d.querySelector("#out h2") || {}).textContent || "";
const button = (d, text) => [...d.querySelectorAll("#out button")].find((b) => b.textContent === text);
const reported = (d) => Number((heading(d).match(/(\d+) reported/) || [])[1]);

(async () => {
  let p = await page();
  check("tabs are present", [...p.d.querySelectorAll("#tabs button")].map((b) => b.textContent).join().startsWith("Ask,Defend,Match,Detect,What's new"));
  check("footer carries the MITRE attribution", /not affiliated/i.test(p.d.querySelector("footer").textContent));

  await ask(p, "ask", "Which groups use Mimikatz?");
  const cited = p.d.querySelectorAll("#out a[href^='https://attack.mitre.org/']").length;
  check("Ask: facts found and every name cited", /facts found/.test(heading(p.d)) && cited >= 20, `${cited} links`);
  const before = p.d.querySelectorAll("#out section p").length;
  const more = button(p.d, "Show up to 200");
  check("Ask: 'show up to 200' is offered", !!more);
  if (more) { more.click(); await wait(900); }
  check("Ask: show-all returns more facts", p.d.querySelectorAll("#out section p").length > before);
  check("Copy as text is offered", !!button(p.d, "Copy as text"));

  p = await page();
  await ask(p, "ask", "Which groups use Mimikats?");
  const chip = button(p.d, "Mimikatz");
  check("typo: 'Did you mean Mimikatz' is offered", !!chip);
  if (chip) { chip.click(); await wait(900); }
  check("typo: clicking it answers the corrected question", /facts found/.test(heading(p.d)));

  p = await page("/?m=plan&q=APT29&p=Linux");
  const linux = [...p.d.querySelectorAll("#plats input")].find((i) => i.value === "Linux");
  check("shared link restores tab, question and platform", p.d.querySelector("[aria-pressed=true]").textContent === "Defend" && p.d.getElementById("q").value === "APT29" && linux && linux.checked);
  const trimmed = reported(p.d);
  p = await page();
  await ask(p, "plan", "APT29");
  const full = reported(p.d);
  check("My environment trims the plan", trimmed > 0 && trimmed < full, `${trimmed} of ${full}`);

  check("Defend: a report download is offered", !!p.d.querySelector("#out a[href^='/api/report?q=APT29']"));

  await ask(p, "new", "");
  check("What's new: list, feed link, and the old text is cleared", /newly exploited CVEs/.test(heading(p.d)) && !!p.d.querySelector("#out a[href^='/api/new.atom']") && p.d.getElementById("q").value === "");

  p = await page();
  const orig = p.w.fetch;
  p.w.fetch = async (x, o) => { if (String(x).includes("q=slow")) await wait(700); return orig(x, o); };
  p.d.querySelector("[data-mode=ask]").click();
  const go = (t) => { p.d.getElementById("q").value = t; p.d.getElementById("f").dispatchEvent(new p.w.Event("submit", { cancelable: true })); };
  go("slow Mimikatz"); go("Which groups use Mimikatz?");
  await wait(1600);
  const lines = [...p.d.querySelectorAll("#out section p")].map((x) => x.textContent);
  check("a slow old search cannot overwrite a newer one", lines.length > 0 && !lines.some((l) => /^Mimikatz \(/.test(l)), heading(p.d));

  console.log(failed ? `\n${failed} FAILED` : "\nall flows passed");
  process.exit(failed ? 1 : 0);
})();
