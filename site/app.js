// Playground glue: loads the Go detector (guard.wasm) and renders its output.
(() => {
  const KIND_LABEL = {aadhaar:"Aadhaar", aadhaar_vid:"Aadhaar VID", pan:"PAN", gstin:"GSTIN", upi:"UPI ID", mobile:"Mobile",
    card:"Card", email:"Email", bank_account:"Bank account", voter_id:"Voter ID"};
  const $ = s => document.querySelector(s);
  const inEl = $("#in"), outEl = $("#out"), statusEl = $("#status"), kindsEl = $("#kinds");
  const state = {mode:"mask", off:new Set(), seed:2027, ready:false, key:randomKey()};

  function randomKey(){ const a = new Uint8Array(24); crypto.getRandomValues(a); return Array.from(a, b => b.toString(16).padStart(2,"0")).join(""); }
  function esc(s){ return s.replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c])); }

  function buildChips(kinds){
    kindsEl.innerHTML = kinds.map(k =>
      `<button type="button" class="chip" data-kind="${k}" aria-pressed="true" style="--c:var(--k-${k})"><i></i>${KIND_LABEL[k]||k} <b data-count="${k}">0</b></button>`).join("");
    kindsEl.addEventListener("click", e => {
      const b = e.target.closest(".chip"); if (!b) return;
      const k = b.dataset.kind, on = b.getAttribute("aria-pressed") === "true";
      b.setAttribute("aria-pressed", on ? "false" : "true");
      on ? state.off.add(k) : state.off.delete(k);
      render();
    });
  }

  let last = null;
  function render(){
    if (!state.ready) return;
    const t0 = performance.now();
    const res = JSON.parse(window.guardRun(inEl.value, state.mode, state.key, [...state.off].join(","), $("#ignore").value, $("#bare").checked));
    const ms = performance.now() - t0;
    last = res;
    outEl.innerHTML = (res.segments||[]).map(s => s.k
      ? `<span class="t" tabindex="0" style="--c:var(--k-${s.k})" data-kind="${esc(KIND_LABEL[s.k]||s.k)}" data-orig="${esc(s.o)}">${esc(s.t)}</span>`
      : esc(s.t)).join("") || "<span style='color:var(--tape-dim)'>Nothing to show yet.</span>";
    let total = 0;
    document.querySelectorAll("[data-count]").forEach(el => { const n = res.counts[el.dataset.count] || 0; el.textContent = n; total += n; });
    const lines = inEl.value ? inEl.value.split("\n").length : 0;
    statusEl.innerHTML = `<span><b>${total}</b> identifiers masked in <b>${lines}</b> lines</span><span>${ms.toFixed(1)} ms in your browser</span>` +
      (state.mode === "hash" ? `<span>Hash key for this visit: <span class="mono">${state.key.slice(0,8)}…</span> (random, reload for a new one)</span>` : "");
  }

  let timer; const soon = () => { clearTimeout(timer); timer = setTimeout(render, 120); };
  inEl.addEventListener("input", soon);
  $("#ignore").addEventListener("input", soon);
  $("#bare").addEventListener("change", render);
  document.querySelectorAll("[data-mode]").forEach(b => b.addEventListener("click", () => {
    state.mode = b.dataset.mode;
    document.querySelectorAll("[data-mode]").forEach(x => x.setAttribute("aria-pressed", String(x === b)));
    render();
  }));
  $("#sample").addEventListener("click", () => { state.seed += 1; inEl.value = window.guardSample(state.seed, 8); render(); });

  async function copy(text, btn){
    try { await navigator.clipboard.writeText(text); const o = btn.textContent; btn.textContent = "Copied"; setTimeout(() => btn.textContent = o, 1200); }
    catch { btn.textContent = "Copy failed"; }
  }
  $("#copyOut").addEventListener("click", e => last && copy(last.output, e.currentTarget));
  $("#copyCfg").addEventListener("click", e => copy($("#cfg").innerText.replace(/^Copy\s*/, ""), e.currentTarget));

  const go = new Go();
  const load = WebAssembly.instantiateStreaming
    ? WebAssembly.instantiateStreaming(fetch("guard.wasm"), go.importObject).catch(() => fetch("guard.wasm").then(r => r.arrayBuffer()).then(b => WebAssembly.instantiate(b, go.importObject)))
    : fetch("guard.wasm").then(r => r.arrayBuffer()).then(b => WebAssembly.instantiate(b, go.importObject));
  load.then(r => {
    go.run(r.instance);
    state.ready = true;
    buildChips(window.guardKinds.split(","));
    inEl.value = window.guardSample(state.seed, 8) +
      "\nINFO login user=meera.s@example.in phone=+91 98765 43210 note=\"asked for callback\" awb=252919378907";
    render();
  }).catch(err => {
    outEl.innerHTML = `<div class="loading" style="color:var(--bad)">Couldn't load the detector in this browser (${esc(String(err.message||err))}).</div>`;
  });
})();
