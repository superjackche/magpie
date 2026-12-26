// Settings › Privacy & Security's Models folder (MetalHqa on X: on Windows both local
// models went onto the C: drive): where they are downloaded, under an
// Advanced fold since it is set once. Move… picks a folder in the system's
// picker and the models are moved there in the background, copied and
// checked before the old ones go; Move back is magpie's cache.
// Privacy Filter's GPU sits in the same fold (gunmu0721 on X: it ran on
// his display's small card): Automatic, each GPU pf-serve lists, or the CPU.
// privacymodel.js imports this, so it weighs nothing on the core. Both
// rows go under the Privacy page's one Advanced (privacyFold, in the
// redact plugin's settings.js), with PP-OCR's, the images' own and the
// gateway's recorded conversations (rigentei on X, devjia on Discord:
// they were folds one after the other).
window.pmFolder = function (row, score, m, act, opts = {}) {
  // a draw the page has since replaced leaves the new one's fold alone
  if (!row.isConnected) return;
  if (!m?.folder || (!m.supported && !m.installed && !m.folderSet && !m.remoteURL && !opts.editRemote)) return void privacyFold("pm", []);
  const r = el("div", "row pref pm-folder");
  const who = el("div", "who"), val = el("div", "val");
  const say = m.moving ? t("Moving the models: {done} of {total}", { done: fmtBytes(m.moveDone || 0), total: fmtBytes(m.moveTotal || 0) }) : m.folder;
  who.append(el("div", "name", t("Models folder")), el("div", "sub wraps pm-folder-dir" + (m.moving ? " say" : ""), say));
  if (m.moveError && !m.moving) who.append(el("div", "sub wraps bad pm-folder-said", t("The move stopped: {error}", { error: m.moveError })));
  else if (m.moveLeft && !m.moving) who.append(el("div", "sub wraps bad pm-folder-said", t("Moved, but the old copy couldn't be deleted: {paths}", { paths: m.moveLeft })));
  const btn = (label, fn) => { const b = el("button", "text", label); b.type = "button"; b.disabled = !!m.moving; b.onclick = fn; return b; };
  val.append(btn(t("Move…"), () => act("folder", "", 0, "")));
  if (m.folderSet) val.append(btn(t("Move back"), () => act("folder", "", 0, "default")));
  r.append(who, val);
  const rem = pmRemote(m, opts);
  const open = !!m.folderSet || !!m.moving || !!m.moveError || !!m.runOn || m.model === "remote" || !!opts.editRemote;
  privacyFold("pm", [rem, pmDevice(m, act), r].filter(Boolean), open);
  if (opts.editRemote && rem) rem.querySelector(".pm-remote-url")?.focus();
};

// pmRemote is the remote masking server form under Privacy › Advanced,
// shown only while Remote server is selected, configured, or being set up
// so default Privacy Advanced rows stay unchanged.
function pmRemote(m, opts) {
  if (m.model !== "remote" && !m.remoteURL && !opts.editRemote) return null;
  const live = document.querySelector("#privacyMoreList > .pm-remote");
  if (live && live.contains(document.activeElement)) return live;
  const r = el("div", "row pref pm-remote");
  const who = el("div", "who"), val = el("div", "val pm-remote-val");
  who.append(
    el("div", "name", t("Remote masking server")),
    el("div", "sub wraps", t("Use another magpie on your local network or over HTTPS so this computer doesn't download model weights"))
  );
  const note = el("div", "sub wraps pm-remote-note");
  const urlIn = el("input", "pm-remote-url");
  urlIn.type = "url";
  urlIn.placeholder = "http://192.168.1.50:3999";
  urlIn.value = m.remoteURL || "";
  urlIn.setAttribute("aria-label", t("Server URL"));
  const keyIn = el("input", "pm-remote-key");
  keyIn.type = "password";
  keyIn.autocomplete = "off";
  keyIn.placeholder = m.remoteHasKey ? t("API key saved (leave blank to keep)") : t("Gateway API key");
  keyIn.setAttribute("aria-label", t("API key"));
  let modelVal = m.remoteModel || "";
  const modelLabel = (v) => v === "astrlink-guard" ? "AstrLink Guard" : v === "privacy-filter" ? "Privacy Filter" : t("Server's default");
  const pickBtn = el("button", "sess-pick pm-remote-model");
  pickBtn.type = "button";
  menuOpener(pickBtn);
  pickBtn.title = t("Remote model");
  const pickSpan = el("span", "", modelLabel(modelVal));
  pickBtn.append(pickSpan, svg(CHEV, 11, 1.6));
  pickBtn.onclick = (e) => {
    e.stopPropagation();
    if (pickBtn.classList.contains("open")) return closeProtoMenu();
    const mOpts = [
      { v: "", name: t("Server's default"), literalName: true },
      { v: "astrlink-guard", name: "AstrLink Guard", literalName: true },
      { v: "privacy-filter", name: "Privacy Filter", literalName: true },
    ];
    openProtoMenu(pickBtn, mOpts, modelVal, (v) => { modelVal = v; pickSpan.textContent = modelLabel(v); }, "Remote model", "sess-menu", "right");
  };
  const payload = () => {
    const url = urlIn.value.trim();
    const key = keyIn.value.trim();
    return { url, key, keySet: key !== "", remoteModel: modelVal };
  };
  const setNote = (text, bad) => {
    note.textContent = text;
    note.className = "sub wraps pm-remote-note" + (bad ? " bad" : " say");
    if (!note.isConnected && text) who.append(note);
  };
  const testBtn = el("button", "text", t("Test"));
  testBtn.type = "button";
  testBtn.onclick = () => {
    testBtn.disabled = true;
    api("privacy-model", { do: "remote-test", ...payload() }).then((res) => {
      const st = res?.status || {};
      const dev = st.device || st.via || "";
      setNote(dev ? t("Connected: {model} ({device})", { model: st.model || "remote", device: dev }) : t("Connected: {model}", { model: st.model || "remote" }), false);
    }).catch((e) => setNote(e?.message || String(e), true)).finally(() => { testBtn.disabled = false; });
  };
  const saveBtn = el("button", "text", t("Save"));
  saveBtn.type = "button";
  saveBtn.onclick = () => {
    saveBtn.disabled = true;
    const pld = payload();
    api("privacy-model", { do: "remote", ...pld }).then((next) => {
      keyIn.value = "";
      if (opts.onRemoteSaved) opts.onRemoteSaved(next, !!opts.editRemote && !!pld.url);
    }).catch((e) => setNote(e?.message || String(e), true)).finally(() => { saveBtn.disabled = false; });
  };
  const inputs = el("div", "pm-remote-inputs");
  inputs.append(urlIn, keyIn);
  const actions = el("div", "pm-remote-actions");
  actions.append(pickBtn, testBtn, saveBtn);
  if (m.remoteURL) {
    const clearBtn = el("button", "text", t("Clear"));
    clearBtn.type = "button";
    clearBtn.onclick = () => {
      clearBtn.disabled = true;
      api("privacy-model", { do: "remote", url: "" }).then((next) => {
        if (opts.onRemoteSaved) opts.onRemoteSaved(next, false);
      }).catch((e) => setNote(e?.message || String(e), true)).finally(() => { clearBtn.disabled = false; });
    };
    actions.append(clearBtn);
  }
  val.append(inputs, actions);
  r.append(who, val);
  return r;
}
// pmDevice is where Privacy Filter runs (privacy-model's runOn), for it on
// disk with a GPU to pick, or a pick made: "" is pf-serve's own pick, the
// discrete GPU with the most memory.
function pmDevice(m, act) {
  if (m.model !== "privacy-filter" || !m.installed || !(m.listing || m.devices?.length || m.runOn)) return null;
  const r = el("div", "row pref pm-device");
  const who = el("div", "who"), val = el("div", "val");
  who.append(el("div", "name", t("Runs the model on")));
  const gpus = m.devices || [];
  const cur = m.runOn || "auto";
  const gpu = gpus.find((g) => g.id === m.runOn);
  if (m.runOn && m.runOn !== "cpu" && !gpu && !m.listing) who.append(el("div", "sub wraps bad pm-device-gone", t("{device} isn't on this computer now", { device: m.runOn })));
  const b = el("button", "sess-pick pm-device-pick");
  b.type = "button";
  menuOpener(b);
  b.title = t("Runs the model on");
  b.append(el("span", "", cur === "auto" ? t("Automatic") : cur === "cpu" ? "CPU" : gpu?.description || m.runOn), svg(CHEV, 11, 1.6));
  b.onclick = (e) => {
    e.stopPropagation();
    if (b.classList.contains("open")) return closeProtoMenu();
    const opts = [{ v: "auto", name: "Automatic", note: "The GPU with the most memory" },
      ...gpus.map((g) => ({ v: g.id, name: g.description, literalName: true, note: g.type === "igpu" ? "Integrated GPU" : pmVRAM(g.memory) })),
      { v: "cpu", name: "CPU", literalName: true, note: "Slower, leaves the GPU free" }];
    openProtoMenu(b, opts, cur, (v) => v !== cur && act("device", "", 0, "", v === "auto" ? "" : v), "Runs the model on", "sess-menu", "right");
  };
  val.append(b);
  r.append(who, val);
  return r;
}
// pmVRAM is a card's memory as its box says it: 2 GiB is "2 GB", where
// fmtBytes would say 2.1.
function pmVRAM(n) {
  if (!n) return "";
  return n >= 2 ** 30 ? Math.round(n / 2 ** 29) / 2 + " GB" : fmtBytes(n);
}
