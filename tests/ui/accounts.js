// Signed-in screens in a simulated browser. Usage: node accounts.js BASE_URL "cookieA|cookieB"
// (tests/test_ui_accounts.py starts a server, signs two people in and runs this.)
const { JSDOM } = require("jsdom");
const BASE = process.argv[2].replace(/\/$/, "");
const [cookieA, cookieB] = process.argv[3].split("|");
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const check = (name, ok, detail = "") => { console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? " (" + detail + ")" : ""}`); if (!ok) failed++; };
async function open(cookie) {
  const url = BASE + "/?m=alerts";
  const html = await (await fetch(url)).text();
  const dom = new JSDOM(html, { runScripts: "dangerously", url, beforeParse(w) {
    w.fetch = (x, o = {}) => fetch(new URL(x, url), { ...o, headers: { ...(o.headers || {}), Cookie: cookie || "", Origin: BASE } });
    w.confirm = () => true;
  } });
  await wait(1200);
  return dom.window.document;
}
const heading = (d) => (d.querySelector("#out h2") || {}).textContent || "";
const button = (d, text) => [...d.querySelectorAll("#out button")].find((b) => b.textContent.startsWith(text));
const message = (d) => [...d.querySelectorAll("#out p")].map((p) => p.textContent).find((t) => /allows|Saved/.test(t)) || "";
(async () => {
  let d = await open(cookieA);
  check("signed-in screen names the person and plan", /^Signed in as a@example\.com \(free plan\)/.test(heading(d)), heading(d));
  const box = d.querySelector("#out input");
  box.value = "microsoft, fortinet, ivanti, vmware"; button(d, "Save").click(); await wait(700);
  check("more products than the plan allows is refused with a clear message", /allows 3 products/.test(message(d)), message(d));
  box.value = "microsoft, fortinet, ivanti"; button(d, "Save").click(); await wait(700);
  check("a list within the limit is saved", /^Saved: fortinet, ivanti, microsoft/.test(message(d)), message(d));
  d = await open(cookieA);
  check("the saved list survives a reload", d.querySelector("#out input").value === "fortinet, ivanti, microsoft");
  button(d, "Sign out").click(); await wait(800);
  check("signing out returns to the sign-in form", heading(d) === "Get alerts by email", heading(d));
  d = await open("");
  const hrefs = [...d.querySelectorAll("#out a")].map((a) => a.href), footer = [...d.querySelectorAll("footer a")].map((a) => a.href);
  check("the sign-in form links the privacy policy and terms", hrefs.includes("https://example.com/privacy") && hrefs.includes("https://example.com/terms"), hrefs.join(" "));
  check("the footer links them too", footer.includes("https://example.com/privacy"));
  d.querySelector("#out input").value = "someone@example.com";
  button(d, "Send sign-in link").click(); await wait(800);
  check("asking for a sign-in link tells the person to check their email", heading(d) === "Check your email", heading(d));
  d = await open(cookieB);
  button(d, "Delete my account").click(); await wait(900);
  check("deleting an account returns to the sign-in form", heading(d) === "Get alerts by email", heading(d));
  const me = await fetch(BASE + "/api/me", { headers: { Cookie: cookieB } });
  check("the deleted person's old session no longer works", me.status === 401, String(me.status));
  console.log(failed ? `\n${failed} FAILED` : "\nall signed-in flows passed");
  process.exit(failed ? 1 : 0);
})();
