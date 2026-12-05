// The screens' untried XSS cases: open each screen that shows an attack-text record and
// check (1) the text is shown exactly as typed, (2) nothing ran (no dialog, no page error),
// (3) no element was injected, (4) the console shows no CSP violation. Screenshots go to
// gap-run/screens/. Reads the demo password from the backend .env; never prints it.
const fs = require("node:fs");
const path = require("node:path");
const { createRequire } = require("node:module");
const FRONTEND = "C:/Users/mtros/Programming/Workforce_Ops_App/workforce-ops-frontend/package.json";
const { chromium } = createRequire(FRONTEND)("@playwright/test");

const BASE = "http://localhost:8080";
const OUT = path.join(__dirname, "gap-run");
const ids = JSON.parse(fs.readFileSync(path.join(OUT, "xss-ids.json"), "utf8"));
const env = fs.readFileSync("C:/Users/mtros/Programming/Workforce_Ops_App/workforce-ops-backend/.env", "utf8");
const PASSWORD = env.split(/\r?\n/).find((l) => l.startsWith("DEMO_PASSWORD=")).split("=").slice(1).join("=").trim().replace(/^["']|["']$/g, "");
fs.mkdirSync(path.join(OUT, "screens"), { recursive: true });
const results = [];

async function signedIn(browser, email) {
  const context = await browser.newContext();
  const answer = await context.request.post(`${BASE}/api/sessions`, {
    headers: { Origin: BASE },
    data: { email, password: PASSWORD },
  });
  if (answer.status() !== 201) throw new Error(`sign-in ${email}: ${answer.status()}`);
  return context;
}

/** Open a page (optionally act on it), then judge it for the texts given. */
async function screen(context, who, label, url, texts, act) {
  const page = await context.newPage();
  const dialogs = [], errors = [], csp = [];
  page.on("dialog", (d) => { dialogs.push(d.message()); d.dismiss().catch(() => {}); });
  page.on("pageerror", (e) => errors.push(String(e).slice(0, 120)));
  page.on("console", (m) => { if (/Content Security Policy|Refused to (execute|load|apply)/i.test(m.text())) csp.push(m.text().slice(0, 160)); });
  await page.goto(BASE + url, { waitUntil: "networkidle" });
  await page.waitForTimeout(800);
  let actNote = "";
  if (act) {
    try { actNote = (await act(page)) || ""; await page.waitForTimeout(800); } catch (e) { actNote = `could not act: ${String(e).slice(0, 100)}`; }
  }
  const found = await page.evaluate((list) => {
    const all = document.body.textContent || "";
    const values = [...document.querySelectorAll("input, select, option")].map((e) => e.value + " " + (e.textContent || "")).join(" ");
    return list.map((t) => all.includes(t) || values.includes(t));
  }, texts);
  const injected = await page.evaluate(() =>
    document.querySelectorAll('img[src="x"], svg[onload], [onerror], [onload]').length);
  const file = `screens/${who}-${label.replace(/[^a-z0-9]+/gi, "-").toLowerCase()}.png`;
  await page.screenshot({ path: path.join(OUT, file), fullPage: true });
  const pass = found.every(Boolean) && !dialogs.length && !errors.length && !csp.length && injected === 0;
  results.push({ who, label, url, texts_shown: Object.fromEntries(texts.map((t, i) => [t, found[i]])), dialogs, page_errors: errors, csp_violations: csp, injected_elements: injected, note: actNote, screenshot: file, pass });
  console.log(`${pass ? "PASS" : "LOOK"} ${who.padEnd(7)} ${label} :: shown ${found.map((f) => (f ? "yes" : "NO")).join("/")}, dialogs ${dialogs.length}, errors ${errors.length}, csp ${csp.length}, injected ${injected} ${actNote}`);
  await page.close();
}

(async () => {
  const browser = await chromium.launch();
  try {
    const week = `department=${ids.kitchen}&week=${ids.week}`;
    // Ana, the Kitchen manager: the week with the person's shift, its details, and Review time off.
    let ctx = await signedIn(browser, "ana.diaz@example.com");
    await screen(ctx, "ana", "department week card", `/pages/schedule.html?${week}`, [ids.name, ids.role_text]);
    await screen(ctx, "ana", "shift details pop-up", `/pages/schedule.html?${week}`, [ids.name, ids.role_text], async (page) => {
      await page.getByText(ids.name, { exact: false }).first().click();
      return "opened the shift";
    });
    await screen(ctx, "ana", "review time off", "/pages/time-off-review.html", [ids.name]);
    await ctx.close();
    // The person with the attack-text name: My week for that week.
    ctx = await signedIn(browser, "audit.xss.person@example.com");
    await screen(ctx, "person", "my week", `/pages/my-shifts.html?week=${ids.week}`, [ids.name, ids.role_text]);
    await ctx.close();
    // Olivia, the reviewer of the Administrator grant: Approvals.
    ctx = await signedIn(browser, "olivia.hart@example.com");
    await screen(ctx, "olivia", "approvals", "/pages/admin-approvals.html", [ids.name]);
    await ctx.close();
    // Marcus: the department name on every screen that lists departments.
    ctx = await signedIn(browser, "marcus.lee@example.com");
    await screen(ctx, "marcus", "departments and teams", "/pages/admin-structure.html", [ids.dept_name]);
    await screen(ctx, "marcus", "calendar department picker", `/pages/schedule.html?department=${ids.dept}&week=${ids.week}`, [ids.dept_name]);
    await screen(ctx, "marcus", "people list", "/pages/admin-people.html", [ids.dept_name, ids.name]);
    await screen(ctx, "marcus", "give a role: which one", "/pages/admin-people.html", [ids.dept_name], async (page) => {
      await page.getByText("Audit Dept Person", { exact: false }).first().click();
      await page.waitForTimeout(500);
      await page.getByRole("button", { name: /Give a role/ }).first().click();
      await page.waitForTimeout(500);
      return "opened Give a role for Audit Dept Person";
    });
    await ctx.close();
  } finally {
    await browser.close();
  }
  fs.writeFileSync(path.join(OUT, "xss-screens.json"), JSON.stringify(results, null, 1));
})();
