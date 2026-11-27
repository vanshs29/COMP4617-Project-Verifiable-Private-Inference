let __logEntries = [];
let __technicalView = localStorage.getItem("technicalView") === "1";

function connectLiveLog(elementId) {
  const el = document.getElementById(elementId);
  window.__logEl = el;
  const es = new EventSource("/events");
  es.onmessage = (ev) => {
    const entry = JSON.parse(ev.data);
    if (entry.type === "clear") {
      __logEntries = [];
      el.innerHTML = "";
      return;
    }
    __logEntries.push(entry);
    appendLogLine(el, entry);
  };
}

function appendLogLine(el, entry) {
  const div = document.createElement("div");
  div.className = "line lvl-" + entry.level;
  const text = __technicalView ? (entry.technical || entry.simple) : entry.simple;
  div.innerHTML = `<span class="time">${entry.time}</span>${escapeHtml(text)}`;
  el.appendChild(div);
  el.scrollTop = el.scrollHeight;
}

function rerenderLog() {
  const el = window.__logEl;
  if (!el) return;
  el.innerHTML = "";
  for (const entry of __logEntries) appendLogLine(el, entry);
}

function initTechnicalToggle(checkboxId) {
  const box = document.getElementById(checkboxId);
  if (!box) return;
  box.checked = __technicalView;
  box.addEventListener("change", () => {
    __technicalView = box.checked;
    localStorage.setItem("technicalView", __technicalView ? "1" : "0");
    rerenderLog();
    document.dispatchEvent(new CustomEvent("technicalViewChanged", { detail: __technicalView }));
  });
}

async function clearLog() {
  await postJson("/log/clear");
  // The server pushes a "clear" event back over SSE to every connected tab
  // (including this one), so the pane updates from that, not from here.
}

function escapeHtml(s) {
  const d = document.createElement("div");
  d.textContent = s;
  return d.innerHTML;
}

async function postJson(url, body) {
  const resp = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { ok: resp.ok, status: resp.status, data: await resp.json().catch(() => null) };
}

async function getJson(url) {
  const resp = await fetch(url);
  return { ok: resp.ok, status: resp.status, data: await resp.json().catch(() => null) };
}

function initTabs(tabbarId, onShow) {
  const bar = document.getElementById(tabbarId);
  const tabs = bar.querySelectorAll(".tab");
  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      tabs.forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      const target = tab.dataset.tab;
      (bar.closest(".panel") || bar.parentElement).querySelectorAll(".tab-panel").forEach((p) => {
        p.classList.toggle("active", p.dataset.tabPanel === target);
      });
      if (onShow) onShow(target);
    });
  });
}
