// Run with Node's test runner and Playwright on the module path; see README.md.
// Settings › Privacy & Security's Remote masking server (#5472, #3578):
// picking Remote server when unconfigured opens the Remote masking server form
// under Advanced without disrupting the active model; Test probes the server
// and shows its status; Save persists URL/key/model and switches to Remote
// server; and nothing overflows at 1100px or 420px.
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const path = require("node:path");
const { test } = require("node:test");
const { chromium, webkit } = require("playwright");
const { watchSettingsReads, settingsDrawn, reach } = require("./reader.cjs");

const assets = path.resolve(process.env.MAGPIE_ASSETS || path.join(__dirname, "../assets"));
const words = {
  en: { pick: "Remote server", heading: "Remote masking server", test: "Test", save: "Save", connected: "Connected: astrlink-guard (MTL0)" },
  zh: { pick: "远程服务器", heading: "远程脱敏服务器", test: "测试", save: "保存", connected: "已连接：astrlink-guard（MTL0）" },
  "zh-TW": { pick: "遠端伺服器", heading: "遠端脫敏伺服器", test: "測試", save: "儲存", connected: "已連線：astrlink-guard（MTL0）" },
  ja: { pick: "リモートサーバー", heading: "リモートマスキングサーバー", test: "テスト", save: "保存", connected: "接続済み：astrlink-guard（MTL0）" },
  de: { pick: "Remoteserver", heading: "Remote-Maskierungsserver", test: "Testen", save: "Speichern", connected: "Verbunden: astrlink-guard (MTL0)" },
};

function serve(lang, stateObj, posts) {
  const settings = () => ({ lang, theme: "light", redact: true, redactPersonal: false, imageReader: "Vision" });
  const appState = { agents: [], profiles: [], settings: settings() };
  return async (r) => {
    const url = new URL(r.request().url());
    const json = (data) => r.fulfill({ json: data });
    if (url.pathname === "/boot.js") return r.fulfill({ contentType: "text/javascript", body: `window.bootPrefs = {lang:"${lang}",theme:"light",web:true};` });
    if (url.pathname === "/wails/runtime.js") return r.fulfill({ contentType: "text/javascript", body: "export const Window = {};" });
    if (url.pathname === "/api/state") return json(appState);
    if (url.pathname === "/api/settings") return json(settings());
    if (url.pathname === "/api/privacy-model") {
      if (r.request().method() === "POST") {
        const body = JSON.parse(r.request().postData());
        posts.push(body);
        if (body.do === "remote-test") {
          return json({ ok: true, status: { model: "astrlink-guard", installed: true, running: true, gpu: true, device: "MTL0" } });
        }
        if (body.do === "remote") {
          stateObj.remoteURL = body.url || "";
          stateObj.remoteHasKey = !!body.key || (!!stateObj.remoteURL && stateObj.remoteHasKey);
          stateObj.remoteModel = body.remoteModel || "";
          stateObj.remoteInstalled = !!stateObj.remoteURL;
          stateObj.remoteHost = stateObj.remoteURL ? new URL(stateObj.remoteURL).host : "";
        }
        if (body.do === "pick" && body.model === "remote") {
          stateObj.active = "remote";
          stateObj.on = true;
          stateObj.running = true;
        }
      }
      const guard = { model: "astrlink-guard", supported: true, installed: true, managedWeights: true, size: 39000000 };
      const remote = {
        model: "remote",
        supported: true,
        installed: stateObj.remoteInstalled,
        managedWeights: false,
        remote: true,
        remoteHost: stateObj.remoteHost,
        running: stateObj.active === "remote" && stateObj.running,
        gpu: stateObj.active === "remote",
        device: stateObj.active === "remote" ? "MTL0" : "",
      };
      const cur = stateObj.active === "remote" ? remote : guard;
      return json({
        ...cur,
        on: stateObj.on,
        chosen: stateObj.active === "remote",
        minScore: 0.8,
        defaultScore: 0.8,
        folder: "~/Library/Caches/magpie",
        remoteURL: stateObj.remoteURL || undefined,
        remoteHasKey: stateObj.remoteHasKey || undefined,
        remoteModel: stateObj.remoteModel || undefined,
        models: [guard, remote],
      });
    }
    if (url.pathname === "/api/groups") return json({ models: [], groups: [], pools: [] });
    if (url.pathname === "/api/providers") return json({ providers: [], presets: [], excluded: [], gateway: { running: true, window: true, url: "http://127.0.0.1:3999" } });
    if (url.pathname.startsWith("/api/")) return json({});
    const file = path.join(assets, url.pathname === "/" ? "index.html" : url.pathname);
    const contentType = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png" }[path.extname(file)];
    await r.fulfill({ body: await fs.readFile(file), contentType });
  };
}

for (const engine of (process.env.BROWSER ? [process.env.BROWSER] : ["chromium", "webkit"])) {
  for (const lang of (process.env.LANGS ? process.env.LANGS.split(",") : Object.keys(words))) {
    const w = words[lang];
    for (const width of [1100, 420]) {
      test(`${engine} ${lang} ${width}px: configure, test, and enable Remote masking server`, async (t) => {
        const posts = [];
        const stateObj = { active: "astrlink-guard", on: true, running: false, remoteURL: "", remoteHasKey: false, remoteModel: "", remoteInstalled: false, remoteHost: "" };
        const browser = await (engine === "webkit" ? webkit.launch() : chromium.launch({ channel: "chromium" }));
        t.after(() => browser.close());
        const page = await (await browser.newContext({ viewport: { width, height: 1400 } })).newPage();
        page.setDefaultTimeout(8000);
        page.setDefaultNavigationTimeout(60000);
        const errors = [];
        page.on("pageerror", (e) => errors.push(e.message));
        await page.route("**/*", serve(lang, stateObj, posts));
        await watchSettingsReads(page);
        await page.goto("http://magpie.test/?view=settings&tab=privacy");
        await page.locator("#privacyModelRow button.pm-model").waitFor();
        await settingsDrawn(page);

        // Remote row is hidden until Remote server is selected or configured.
        assert.equal(await page.locator("#privacyMoreList .pm-remote").count(), 0);

        // Selecting unconfigured Remote server opens the config row inside Advanced.
        const pick = page.locator("#privacyModelRow button.pm-model");
        await reach(page, pick);
        await pick.click();
        const menu = page.locator(".proto-menu");
        await menu.waitFor();
        await menu.locator(".pm-item", { hasText: w.pick }).click();
        const row = page.locator("#privacyMoreList .pm-remote");
        await row.waitFor();
        assert.equal(await page.locator("#privacyMore").evaluate((d) => d.open), true);
        assert.equal(await row.locator(".name").textContent(), w.heading);

        // Fill URL and API key, test connectivity, then save & activate.
        await row.locator(".pm-remote-url").fill("http://192.168.1.50:3999");
        await row.locator(".pm-remote-key").fill("sk-magpie-test-lan");
        await row.locator("button", { hasText: w.test }).click();
        await page.waitForFunction((want) => document.querySelector(".pm-remote-note")?.textContent === want, w.connected);
        await row.locator("button", { hasText: w.save }).click();
        await page.waitForFunction((want) => document.querySelector("#privacyModelRow button.pm-model")?.textContent.trim() === want, w.pick);

        assert.equal(posts.some((p) => p.do === "remote-test" && p.url === "http://192.168.1.50:3999"), true);
        assert.equal(posts.some((p) => p.do === "remote" && p.url === "http://192.168.1.50:3999" && p.key === "sk-magpie-test-lan"), true);
        assert.equal(posts.some((p) => p.do === "pick" && p.model === "remote"), true);
        const wide = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
        assert(!wide, "nothing wider than the window");
        assert.deepEqual(errors, []);
      });
    }
  }
}
