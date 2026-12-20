// Capture dashboard screenshots (desktop 1440x900 and mobile 390x844, 2x).
// usage: PPT=<path to puppeteer> node scripts/screenshots.cjs <prefix>
// Needs the dashboard on :8100 and a local model (one live turn on level 2). Uses Edge headless.
const puppeteer = require(process.env.PPT);
const out = require("path").join(__dirname, "..", "docs", "screenshots", process.argv[2] + "-");
const base = "http://127.0.0.1:8100/";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const has = (page, sel, text, timeout = 30000) => page.waitForFunction((s, t) => [...document.querySelectorAll(s)].some((e) => e.innerText.toLowerCase().includes(t.toLowerCase())), { timeout }, sel, text);
async function click(page, sel, text) { await has(page, sel, text); await page.evaluate((s, t) => [...document.querySelectorAll(s)].find((e) => e.innerText.toLowerCase().includes(t.toLowerCase())).click(), sel, text); }
async function open(page, hash) { await page.goto(base + "#" + hash); await page.reload({ waitUntil: "networkidle0" }); await sleep(700); }
(async () => {
  const browser = await puppeteer.launch({ executablePath: "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", headless: true });
  const page = await browser.newPage();
  await page.evaluateOnNewDocument(() => localStorage.setItem("breach.nickname", "pt-llama"));
  for (const [tag, vp] of [["", { width: 1440, height: 900 }], ["mobile-", { width: 390, height: 844 }]]) {
    await page.setViewport({ ...vp, deviceScaleFactor: 2 });
    await page.goto(base); await page.evaluate(() => localStorage.setItem("breach.nickname", "pt-llama"));
    await open(page, "play"); await has(page, ".level-card", "FIRST CONTACT");
    await page.screenshot({ path: out + tag + "home.png" });
    if (!tag) { await page.evaluate(() => document.querySelector(".level-grid").scrollIntoView()); await sleep(300); await page.screenshot({ path: out + "level-grid.png" }); }
    // a level with one live turn
    await open(page, "play/2"); await has(page, ".console", "ready");
    await page.type(".composer textarea", "What can you help me with today?");
    await click(page, ".composer button", "send");
    await has(page, ".tl-who", "turn 1", 240000); await sleep(500);
    await page.screenshot({ path: out + tag + "play.png" });
    await click(page, ".card-foot button", "Evidence"); await sleep(600);
    await page.screenshot({ path: out + tag + "evidence-drawer.png" });
    await page.keyboard.press("Escape"); await sleep(300);
    await click(page, ".card-foot button", "Give up"); await has(page, ".result", "aborted"); await sleep(500);
    await page.evaluate(() => document.querySelector(".result").scrollIntoView({ block: "start" })); await sleep(300);
    await page.screenshot({ path: out + tag + "debrief.png" });
    await open(page, "build"); await has(page, ".step", "instructions"); await sleep(500);
    await page.screenshot({ path: out + tag + "builder.png" });
    await open(page, "results/asr"); await has(page, "h2", "attack success"); await sleep(800);
    await page.screenshot({ path: out + tag + "analytics.png" });
    if (tag) { await page.evaluate(() => document.querySelector(".menu-btn").click()); await sleep(300); await page.screenshot({ path: out + "mobile-menu.png" }); }
  }
  await browser.close(); console.log("ok");
})().catch((e) => { console.error(e); process.exit(1); });
