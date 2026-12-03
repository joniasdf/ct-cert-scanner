const GRADE_RANK = { F: 0, D: 1, C: 2, B: 3, A: 4, "N/A": 5 };
const ATTENTION_RANK = { expired: 0, expiring: 1, not_yet_valid: 2, valid: 3, unknown: 4 };

function withBase(path) {
  const base = String(window.CT_BASE_PATH || "").replace(/\/$/, "");
  const suffix = path.startsWith("/") ? path : `/${path}`;
  return base + suffix;
}

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  Object.entries(attrs).forEach(([key, value]) => {
    if (value == null || value === false) return;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key === "html") node.innerHTML = value;
    else node.setAttribute(key, value);
  });
  for (const child of [].concat(children)) {
    if (child == null || child === false) continue;
    node.append(child.nodeType ? child : document.createTextNode(String(child)));
  }
  return node;
}

function bootHome() {
  const form = document.getElementById("scan-form");
  if (!form) return;
  const error = document.getElementById("form-error");
  const button = form.querySelector("button[type=submit]");
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    error.hidden = true;
    button.disabled = true;
    const body = formPayload(form);
    try {
      const response = await fetch(withBase("/api/scans"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(payload.detail || "Could not start the scan.");
      }
      window.location.href = payload.url;
    } catch (exc) {
      error.hidden = false;
      error.textContent = exc.message || "Could not start the scan.";
      button.disabled = false;
    }
  });
}

function formPayload(form) {
  const number = (name, fallback) => {
    const value = Number(form.elements[name].value);
    return Number.isFinite(value) ? value : fallback;
  };
  const checked = (name) => Boolean(form.elements[name].checked);
  return {
    domain: form.elements.domain.value.trim(),
    port: number("port", 443),
    max_hosts: number("max_hosts", 25),
    expiry_days: number("expiry_days", 30),
    ct_timeout: number("ct_timeout", 45),
    ct_retries: number("ct_retries", 4),
    ct_limit: number("ct_limit", 2000),
    concurrency: number("concurrency", 6),
    per_server_connections: number("per_server_connections", 4),
    network_timeout: number("network_timeout", 8),
    network_retries: number("network_retries", 0),
    host_timeout: number("host_timeout", 120),
    connect_jitter: (form.elements.connect_jitter.value || "0.5-10").trim(),
    probe_jitter: (form.elements.probe_jitter.value || "0.1-1").trim(),
    per_ip_concurrency: number("per_ip_concurrency", 2),
    host_deadline: number("host_deadline", 600),
    scan_deadline: number("scan_deadline", 1800),
    connect_failures: number("connect_failures", 2),
    exclude_expired: checked("exclude_expired"),
    ct_only: checked("ct_only"),
    full: checked("full"),
    postgres_fallback: checked("postgres_fallback"),
    certspotter_fallback: checked("certspotter_fallback"),
  };
}

function bootScan() {
  const root = document.getElementById("scan-app");
  if (!root) return;
  const id = root.dataset.scanId;
  const state = {
    id,
    report: null,
    expanded: new Set(),
    hostFilter: "all",
    certFilter: "all",
    query: "",
    hostSort: { key: "grade", dir: 1 },
    certSort: { key: "status", dir: 1 },
  };
  load(state);
}

function streamRecovery(signal, job) {
  if (signal === "sse-error" || signal === "poll-error") {
    return { action: "reconnect", failed: false };
  }
  if (!job) return { action: "reconnect", failed: false };
  if (job.status === "error") {
    return { action: "fail", failed: true, message: job.error || "Scan failed." };
  }
  if (job.status === "done") return { action: "report", failed: false };
  return { action: "wait", failed: false };
}

async function load(state) {
  try {
    const job = await fetchJson(withBase(`/api/scans/${state.id}`));
    const decision = streamRecovery("poll-ok", job);
    paintLog(job.events || []);
    if (decision.action === "report") {
      await showReport(state);
      return;
    }
    if (decision.action === "fail") {
      fail(state, decision.message);
      return;
    }
    subscribe(state);
  } catch (exc) {
    if (String(exc.message || "").includes("not on this server")) {
      fail(state, exc.message);
      return;
    }
    const phase = document.getElementById("progress-phase");
    if (phase) phase.textContent = "Reconnecting";
    subscribe(state);
  }
}

function subscribe(state) {
  let source = null;
  let attempt = 0;
  function connect() {
    if (state.reportShown || state.failed) return;
    try {
      source = new EventSource(withBase(`/api/scans/${state.id}/events`));
    } catch (_exc) {
      state.sseAlive = false;
      ensurePoll(state);
      return;
    }
    source.onmessage = async (message) => {
      state.sseAlive = true;
      attempt = 0;
      const eventId = Number(message.lastEventId);
      if (Number.isFinite(eventId)) {
        if (state.lastEventId != null && eventId <= state.lastEventId) return;
        state.lastEventId = eventId;
      }
      let event;
      try {
        event = JSON.parse(message.data);
      } catch (_exc) {
        return;
      }
      if (event.phase === "eof") {
        state.sseAlive = false;
        source.close();
        let job = null;
        try {
          job = await fetchJson(withBase(`/api/scans/${state.id}`));
        } catch (_exc) {
          job = event.message === "error" ? { status: "error", error: event.error } : { status: "running" };
        }
        const decision = streamRecovery("sse-eof", job);
        if (decision.action === "fail") {
          paintLog(job.events || []);
          fail(state, decision.message);
          return;
        }
        if (decision.action === "report") {
          if (job.events) paintLog(job.events);
          await showReport(state);
          return;
        }
        window.setTimeout(connect, 1000);
        ensurePoll(state);
        return;
      }
      applyLiveEvent(event);
    };
    source.onerror = () => {
      if (state.reportShown || state.failed) return;
      state.sseAlive = false;
      source.close();
      attempt += 1;
      const decision = streamRecovery("sse-error", null);
      if (decision.action !== "reconnect") return;
      const phase = document.getElementById("progress-phase");
      if (phase && !state.reportShown) phase.textContent = "Reconnecting";
      window.setTimeout(connect, Math.min(5000, 400 * attempt));
      ensurePoll(state);
    };
  }
  connect();
  ensurePoll(state);
}

function ensurePoll(state) {
  if (state.polling) return;
  state.polling = true;
  poll(state);
}

async function poll(state) {
  if (state.reportShown || state.failed) return;
  try {
    const job = await fetchJson(withBase(`/api/scans/${state.id}`));
    const decision = streamRecovery("poll-ok", job);
    if (!state.sseAlive) paintLog(job.events || []);
    if (decision.action === "report") {
      await showReport(state);
      return;
    }
    if (decision.action === "fail") {
      paintLog(job.events || []);
      fail(state, decision.message);
      return;
    }
  } catch (_exc) {
    streamRecovery("poll-error", null);
    const phase = document.getElementById("progress-phase");
    if (phase && !state.reportShown) phase.textContent = "Reconnecting";
  }
  if (!state.reportShown && !state.failed) {
    window.setTimeout(() => poll(state), 2000);
  }
}

async function showReport(state) {
  if (state.reportShown || state.showing) return;
  state.showing = true;
  let report;
  try {
    report = await fetchJson(withBase(`/api/scans/${state.id}/report`));
  } catch (_exc) {
    state.showing = false;
    const phase = document.getElementById("progress-phase");
    if (phase) phase.textContent = "Reconnecting";
    ensurePoll(state);
    return;
  }
  state.report = report;
  document.getElementById("progress-panel").classList.add("is-done");
  document.getElementById("progress-phase").textContent = "Scan complete";
  const activity = document.getElementById("activity");
  if (activity) activity.open = false;
  const bar = document.querySelector(".bar");
  bar.classList.remove("is-busy");
  bar.setAttribute("aria-valuenow", "100");
  document.getElementById("progress-bar").style.width = "100%";
  const mount = document.getElementById("report");
  mount.hidden = false;
  mount.dataset.full = "1";
  mount.replaceChildren(renderReport(state));
  mount.querySelector("#filter-query").addEventListener("input", (event) => {
    state.query = event.target.value.trim().toLowerCase();
    redrawTables(state);
  });
  mount.querySelectorAll("[data-host-filter]").forEach((button) => {
    button.addEventListener("click", () => {
      state.hostFilter = button.dataset.hostFilter;
      syncChips(mount, "[data-host-filter]", "data-host-filter", state.hostFilter);
      redrawTables(state);
    });
  });
  mount.querySelectorAll("[data-cert-filter]").forEach((button) => {
    button.addEventListener("click", () => {
      state.certFilter = button.dataset.certFilter;
      syncChips(mount, "[data-cert-filter]", "data-cert-filter", state.certFilter);
      redrawTables(state);
    });
  });
  redrawTables(state);
  state.reportShown = true;
}

function renderReport(state) {
  const report = state.report;
  const summary = report.summary;
  const root = el("div", {});
  const hero = el("div", { class: "report-hero" }, [
    el("div", {}, [
      el("p", { class: "kicker", text: "Report" }),
      el("h1", { text: report.domain }),
      el("p", {
        class: "muted",
        text: `${report.ct_source} · ${formatWhen(report.finished_at)}`,
      }),
    ]),
    el("div", { class: `stamp grade-${summary.overall_grade}` }, [
      el("span", { text: "Grade" }),
      el("b", { text: summary.overall_grade }),
    ]),
  ]);
  const exports = el("div", { class: "exports" }, [
    el("a", { class: "primary", href: exportUrl(state, "pdf"), text: "Download PDF" }),
    el("a", { class: "ghost", href: exportUrl(state, "json"), text: "JSON" }),
    el("a", { class: "ghost", href: exportUrl(state, "md"), text: "Markdown" }),
    el("a", { class: "ghost", href: exportUrl(state, "html"), text: "HTML" }),
  ]);
  root.append(
    hero,
    exports,
    cards(summary, report.expiry_days),
    el("div", { class: "toolbar" }, [
      el("input", { id: "filter-query", type: "search", placeholder: "Filter hosts, issuers, names" }),
      ...["all", "problems", "unreachable", "expiring"].map((name) =>
        el("button", {
          class: name === "all" ? "chip is-on" : "chip",
          type: "button",
          "data-host-filter": name,
          text: hostFilterLabel(name),
        }),
      ),
    ]),
    el("h2", { text: "Hosts" }),
    el("div", { class: "table-wrap" }, [
      el("table", { class: "grid", id: "host-table" }, [
        el("thead", {}, [
          el("tr", {}, ["Host", "Grade", "PQC", "Certificate", "Expires", "Protocols", "Findings"].map((label, index) => {
            const keys = ["host", "grade", "pqc", "certificate", "expires", "protocols", "findings"];
            return el("th", { text: label, "data-sort": keys[index], scope: "col" });
          })),
        ]),
        el("tbody", { id: "host-body" }),
      ]),
    ]),
    unresolvedBlock(report),
    el("h2", { text: "Findings" }),
    findingsBlock(report),
    el("h2", { text: "Certificates" }),
    el("div", { class: "toolbar" }, ["all", "valid", "expired", "expiring"].map((name) =>
      el("button", {
        class: name === "all" ? "chip is-on" : "chip",
        type: "button",
        "data-cert-filter": name,
        text: name === "all" ? "All certificates" : name[0].toUpperCase() + name.slice(1),
      }),
    )),
    el("div", { class: "table-wrap" }, [
      el("table", { class: "grid", id: "cert-table" }, [
        el("thead", {}, [
          el("tr", {}, ["Status", "Not after", "Not before", "Issuer", "Names"].map((label, index) => {
            const keys = ["status", "not_after", "not_before", "issuer", "names"];
            return el("th", { text: label, "data-sort": keys[index], scope: "col" });
          })),
        ]),
        el("tbody", { id: "cert-body" }),
      ]),
    ]),
    notesBlock(report),
  );
  root.querySelectorAll("#host-table th").forEach((header) => {
    header.addEventListener("click", () => {
      toggleSort(state.hostSort, header.dataset.sort);
      redrawTables(state);
    });
  });
  root.querySelectorAll("#cert-table th").forEach((header) => {
    header.addEventListener("click", () => {
      toggleSort(state.certSort, header.dataset.sort);
      redrawTables(state);
    });
  });
  return root;
}

function redrawTables(state) {
  const query = state.query;
  const hosts = state.report.hosts
    .filter((host) => host.status !== "dns_failure")
    .filter((host) => hostMatches(host, state.hostFilter, query))
    .sort((a, b) => compareHost(a, b, state.hostSort));
  const body = document.getElementById("host-body");
  body.replaceChildren();
  if (!hosts.length) {
    body.append(el("tr", {}, [el("td", { class: "empty", colspan: "7", text: "No hosts match this filter." })]));
  }
  hosts.forEach((host) => {
    const cert = host.certificate || {};
    const protocols = (host.protocols || []).filter((item) => item.supported).map((item) => item.version).join(", ") || "—";
    const findingCount = (host.findings || []).filter((item) => item.severity !== "info").length;
    const rowClass = cert.attention === "expired" ? "is-expired" : cert.attention === "expiring" ? "is-expiring" : "";
    const row = el("tr", { class: rowClass }, [
      el("td", {}, [
        el("button", { class: "expander", type: "button", text: host.hostname, "data-host": host.hostname }),
      ]),
      el("td", { class: `grade-${host.grade}` }, [
        host.grade,
        host.status === "partial" ? el("span", { class: "pill", text: "partial" }) : null,
      ]),
      el("td", {}, [pqcBadge(host.pqc)]),
      el("td", { text: cert.common_name || host.status.replaceAll("_", " ") }),
      el("td", { text: cert.not_after ? cert.not_after.slice(0, 10) : "—" }),
      el("td", { text: protocols }),
      el("td", { text: String(findingCount) }),
    ]);
    const detail = el("tr", { class: "detail" }, [
      el("td", { colspan: "7" }, [hostDetail(host)]),
    ]);
    detail.hidden = !state.expanded.has(host.hostname);
    row.querySelector("button").addEventListener("click", () => {
      if (state.expanded.has(host.hostname)) state.expanded.delete(host.hostname);
      else state.expanded.add(host.hostname);
      detail.hidden = !state.expanded.has(host.hostname);
    });
    body.append(row, detail);
  });

  const certs = state.report.certificates
    .filter((cert) => certMatches(cert, state.certFilter, query))
    .sort((a, b) => compareCert(a, b, state.certSort));
  const certBody = document.getElementById("cert-body");
  certBody.replaceChildren();
  if (!certs.length) {
    certBody.append(el("tr", {}, [el("td", { class: "empty", colspan: "5", text: "No certificates match this filter." })]));
  }
  certs.forEach((cert) => {
    const rowClass = cert.attention === "expired" ? "is-expired" : cert.attention === "expiring" ? "is-expiring" : "";
    certBody.append(
      el("tr", { class: rowClass }, [
        el("td", {}, [el("span", { class: `pill ${cert.attention}`, text: cert.attention.replaceAll("_", " ") })]),
        el("td", { class: "nowrap", text: day(cert.not_after) }),
        el("td", { class: "nowrap", text: day(cert.not_before) }),
        el("td", { text: cert.issuer_cn || "" }),
        el("td", { text: (cert.names || []).join(", ") }),
      ]),
    );
  });
}

function hostDetail(host) {
  const cert = host.certificate || {};
  const facts = el("dl", {});
  const add = (label, value) => {
    if (!value) return;
    facts.append(el("dt", { text: label }), el("dd", { text: value }));
  };
  add("Status", host.status.replaceAll("_", " "));
  add("Address", host.ip_address);
  add("Error", host.error);
  if (cert.common_name) {
    add("Subject", cert.subject || cert.common_name);
    add("Issuer", cert.issuer);
    add("Serial", cert.serial);
    add("Key", cert.key);
    add("Validity", `${day(cert.not_before)} → ${day(cert.not_after)} (${cert.status || "unknown"})`);
    add("Names", (cert.dns_names || []).join(", "));
    add("Trust", cert.trusted ? `Trusted by ${(cert.trust_stores || []).join(", ")}` : "Not trusted");
    add("Hostname", cert.hostname_match ? "Matches this host" : "Does not match this host");
  if (host.pqc) add("Post-quantum key exchange", host.pqc.detail || pqcText(host.pqc));
    add("Validation", cert.validation_error);
  }
  const protocols = el("div", {});
  (host.protocols || []).forEach((item) => {
    const label = item.supported ? `${item.version}: ${(item.suites || []).length} suites` : item.supported === false ? `${item.version}: not offered` : `${item.version}: ${item.error || "not checked"}`;
    protocols.append(el("p", { text: label }));
    (item.weak || []).forEach((name) => protocols.append(el("p", { class: "sev-high", text: name })));
  });
  const checks = el("div", { class: "check-grid" });
  Object.entries(host.checks || {}).forEach(([name, value]) => {
    checks.append(el("div", {}, [el("span", { text: name.replaceAll("_", " ") }), el("b", { text: value })]));
  });
  const findings = el("ul", { class: "notes" });
  (host.findings || []).forEach((item) => {
    findings.append(
      el("li", {}, [
        el("span", { class: `pill ${item.severity}`, text: item.severity }),
        ` ${item.title}. ${item.detail}`,
      ]),
    );
  });
  return el("div", { class: "detail-grid" }, [
    el("div", {}, [facts, findings.childNodes.length ? findings : el("p", { class: "muted", text: "No findings." })]),
    el("div", {}, [el("h3", { text: "Protocols" }), protocols, el("h3", { text: "Checks" }), checks]),
  ]);
}

function findingsBlock(report) {
  const rows = report.findings || [];
  if (!rows.length) return el("p", { class: "muted", text: "No findings above informational." });
  return el("div", { class: "table-wrap" }, [
    el("table", { class: "grid" }, [
      el("thead", {}, [el("tr", {}, ["Severity", "Host", "Finding"].map((label) => el("th", { text: label })))]),
      el("tbody", {}, rows.map((row) =>
        el("tr", {}, [
          el("td", {}, [el("span", { class: `pill ${row.severity}`, text: row.severity })]),
          el("td", { text: row.hostname }),
          el("td", {}, [row.title, el("div", { class: "muted", text: row.detail })]),
        ]),
      )),
    ]),
  ]);
}

function unresolvedBlock(report) {
  const names = (report.hosts || []).filter((host) => host.status === "dns_failure");
  if (!names.length) return el("div", {});
  return el("section", {}, [
    el("h2", { text: "Not resolvable" }),
    el("p", {
      class: "muted",
      text: "These names had no address, so they are not part of the grade.",
    }),
    el("ul", { class: "notes" }, names.map((host) =>
      el("li", { text: `${host.hostname} — ${host.error || "Name did not resolve"}` }),
    )),
  ]);
}

function notesBlock(report) {
  const block = el("section", {});
  const names = report.names || [];
  if ((report.ct_notes || []).length || names.length) {
    block.append(el("h2", { text: "Notes" }));
    const list = el("ul", { class: "notes" });
    (report.ct_notes || []).forEach((note) => list.append(el("li", { text: note })));
    names.forEach((note) => list.append(el("li", { text: `${note.name} — ${note.detail}` })));
    block.append(list);
  }
  return block;
}

function cards(summary, expiryDays) {
  const items = [
    ["Hosts scanned", summary.hosts_scanned],
    ["Partial", summary.hosts_partial ?? 0],
    ["Not resolvable", summary.hosts_unresolved ?? 0],
    ["Unreachable", summary.hosts_failed],
    ["Valid CT certs", summary.certificates_valid],
    ["Expired CT certs", summary.certificates_expired],
    [`Expiring ≤ ${expiryDays}d`, summary.certificates_expiring],
    ["Critical", summary.findings.critical],
    ["High", summary.findings.high],
    ["Medium", summary.findings.medium],
    ["PQC ready", summary.pqc_ready ?? 0],
  ];
  return el("section", { class: "cards" }, items.map(([label, value]) =>
    el("div", { class: "card" }, [el("span", { text: label }), el("strong", { text: String(value) })]),
  ));
}

function hostMatches(host, filter, query) {
  const cert = host.certificate || {};
  const reviewed = host.status === "scanned" || host.status === "partial";
  if (filter === "problems" && !["F", "D", "C"].includes(host.grade) && reviewed) return false;
  if (filter === "unreachable" && reviewed) return false;
  if (filter === "expiring" && !["expiring", "expired"].includes(cert.attention)) return false;
  if (!query) return true;
  const haystack = [
    host.hostname,
    host.grade,
    host.status,
    cert.common_name,
    cert.issuer_cn,
    ...(cert.dns_names || []),
    ...(host.findings || []).map((item) => item.title),
  ].join(" ").toLowerCase();
  return haystack.includes(query);
}

function certMatches(cert, filter, query) {
  if (filter === "valid" && cert.attention !== "valid" && cert.attention !== "expiring") return false;
  if (filter === "expired" && cert.attention !== "expired") return false;
  if (filter === "expiring" && cert.attention !== "expiring") return false;
  if (!query) return true;
  return [cert.issuer_cn, cert.common_name, ...(cert.names || [])].join(" ").toLowerCase().includes(query);
}

function compareHost(a, b, sort) {
  const value = (host) => {
    if (sort.key === "grade") return GRADE_RANK[host.grade] ?? 9;
    if (sort.key === "expires") return host.certificate?.not_after || "9999";
    if (sort.key === "findings") return (host.findings || []).filter((item) => item.severity !== "info").length;
    if (sort.key === "pqc") return pqcText(host.pqc);
    if (sort.key === "certificate") return host.certificate?.common_name || "";
    if (sort.key === "protocols") return (host.protocols || []).filter((item) => item.supported).map((item) => item.version).join(",");
    return host.hostname;
  };
  return compareValues(value(a), value(b), sort.dir);
}

function compareCert(a, b, sort) {
  const value = (cert) => {
    if (sort.key === "status") return ATTENTION_RANK[cert.attention] ?? 9;
    if (sort.key === "issuer") return cert.issuer_cn || "";
    if (sort.key === "names") return (cert.names || []).join(",");
    return cert[sort.key] || "";
  };
  const primary = compareValues(value(a), value(b), sort.dir);
  if (primary !== 0 || sort.key === "not_after") return primary;
  return compareValues(a.not_after || "", b.not_after || "", 1);
}

function compareValues(a, b, dir) {
  if (typeof a === "number" && typeof b === "number") return (a - b) * dir;
  return String(a).localeCompare(String(b)) * dir;
}

function toggleSort(sort, key) {
  if (sort.key === key) sort.dir *= -1;
  else {
    sort.key = key;
    sort.dir = 1;
  }
}

function syncChips(root, selector, attr, value) {
  root.querySelectorAll(selector).forEach((button) => {
    button.classList.toggle("is-on", button.getAttribute(attr) === value);
  });
}

function paintLog(events) {
  const log = document.getElementById("progress-log");
  if (log) log.replaceChildren();
  stateHostsClear();
  events.forEach((event) => applyLiveEvent(event, false));
  const count = document.getElementById("activity-count");
  if (count && log) count.textContent = `(${log.children.length})`;
}

function applyLiveEvent(event, autoscroll = true) {
  appendLog(event, autoscroll);
  updateBar(event);
  updateMeta(event);
  updateLiveHost(event);
}

const liveHosts = new Map();

function stateHostsClear() {
  liveHosts.clear();
  renderLiveHosts();
}

function updateLiveHost(event) {
  if (!event || !event.hostname) return;
  const row = liveHosts.get(event.hostname) || {
    hostname: event.hostname,
    status: "queued",
    detail: "",
    ip: "",
    grade: "",
  };
  if (event.status) row.status = event.status;
  if (event.ip) row.ip = event.ip;
  if (event.detail) row.detail = event.detail;
  else if (event.message && !event.quiet) row.detail = event.message;
  if (event.elapsed_s != null) row.elapsed = event.elapsed_s;
  if (event.result) {
    row.grade = event.result.grade || row.grade;
    if (event.result.error) row.detail = event.result.error;
    row.result = event.result;
  }
  liveHosts.set(event.hostname, row);
  renderLiveHosts();
  if (event.result && ["done", "partial", "timeout", "error", "dns_failure", "connectivity_error"].includes(event.status)) {
    renderPartialHost(row);
  }
}

function renderLiveHosts() {
  const mount = document.getElementById("live-hosts");
  if (!mount) return;
  if (!liveHosts.size) {
    mount.hidden = true;
    mount.replaceChildren();
    return;
  }
  mount.hidden = false;
  const body = el("tbody", {});
  for (const row of liveHosts.values()) {
    body.append(el("tr", {}, [
      el("td", { class: "nowrap", text: row.hostname }),
      el("td", { class: `status-${row.status}`, text: String(row.status || "").replaceAll("_", " ") }),
      el("td", { text: row.grade || "—" }),
      el("td", { class: "nowrap", text: row.ip || "—" }),
      el("td", { text: row.detail || "" }),
    ]));
  }
  mount.replaceChildren(el("table", {}, [
    el("thead", {}, [el("tr", {}, ["Host", "State", "Grade", "Address", "Activity"].map((label) => el("th", { text: label })))]),
    body,
  ]));
}

function renderPartialHost(row) {
  const mount = document.getElementById("report");
  if (!mount || mount.dataset.full === "1") return;
  mount.hidden = false;
  let table = mount.querySelector("#partial-hosts");
  if (!table) {
    mount.replaceChildren(
      el("h2", { text: "Finished hosts" }),
      el("p", { class: "muted", text: "These hosts are done. The full report appears when the scan finishes." }),
      el("div", { class: "table-wrap" }, [
        el("table", { class: "grid", id: "partial-hosts" }, [
          el("thead", {}, [el("tr", {}, ["Host", "Grade", "Status", "Result"].map((label) => el("th", { text: label })))]),
          el("tbody", {}),
        ]),
      ]),
    );
    table = mount.querySelector("#partial-hosts");
  }
  const body = table.querySelector("tbody");
  let existing = body.querySelector(`tr[data-host="${cssEscape(row.hostname)}"]`);
  const cells = [
    el("td", { text: row.hostname }),
    el("td", { text: row.grade || "—" }),
    el("td", { text: String(row.status || "").replaceAll("_", " ") }),
    el("td", { text: row.detail || "" }),
  ];
  if (!existing) {
    existing = el("tr", { "data-host": row.hostname });
    body.append(existing);
  }
  existing.replaceChildren(...cells);
}

function cssEscape(value) {
  if (window.CSS && CSS.escape) return CSS.escape(value);
  return String(value).replace(/"/g, "");
}

function updateMeta(event) {
  const meta = document.getElementById("progress-meta");
  if (!meta || !event) return;
  const bits = [];
  if (event.hosts_total) bits.push(`${event.hosts_done || 0}/${event.hosts_total} hosts`);
  if (event.eta_s) bits.push(`about ${formatDuration(event.eta_s)} left`);
  if (!bits.length && event.message) bits.push(event.message);
  if (bits.length) meta.textContent = bits.join(" · ");
}

function formatDuration(seconds) {
  const total = Math.max(0, Math.round(Number(seconds) || 0));
  if (total < 60) return `${total}s`;
  const minutes = Math.floor(total / 60);
  return `${minutes}m ${String(total % 60).padStart(2, "0")}s`;
}

function pqcText(result) {
  if (!result || result.supported == null) return "not tested";
  return result.supported ? (result.group || "hybrid") : "classical only";
}

function pqcBadge(result) {
  const text = pqcText(result);
  const kind = !result || result.supported == null ? "pqc-unknown" : result.supported ? "pqc-ready" : "pqc-classical";
  return el("span", { class: `pill ${kind}`, text });
}

function appendLog(event, autoscroll = true) {
  if (!event || event.phase === "eof" || event.quiet) return;
  const log = document.getElementById("progress-log");
  if (!log) return;
  const time = event.ts ? event.ts.slice(11, 19) : "";
  const nearBottom = log.scrollHeight - log.scrollTop - log.clientHeight < 48;
  log.append(el("li", {}, [
    time ? el("time", { text: time }) : null,
    el("span", { class: "phase-pill", text: event.phase || "" }),
    event.message || "",
  ]));
  if (autoscroll && nearBottom) log.scrollTop = log.scrollHeight;
  const count = document.getElementById("activity-count");
  if (count) count.textContent = `(${log.children.length})`;
  const phase = document.getElementById("progress-phase");
  if (phase && event.message && !event.quiet) phase.textContent = event.message;
}

function updateBar(event) {
  const bar = document.querySelector(".bar");
  const fill = document.getElementById("progress-bar");
  if (!bar || !fill) return;
  if (event && (event.phase === "done" || event.phase === "error")) {
    bar.classList.remove("is-busy");
    if (event.phase === "done") {
      fill.style.width = "100%";
      bar.setAttribute("aria-valuenow", "100");
    }
    return;
  }
  const total = Number(event.total) || 0;
  const done = Number(event.completed) || 0;
  if (total > 0) {
    bar.classList.remove("is-busy");
    const pct = Math.max(4, Math.min(100, Math.round((done / total) * 100)));
    fill.style.width = `${pct}%`;
    bar.setAttribute("aria-valuenow", String(pct));
  } else {
    bar.classList.add("is-busy");
  }
}

function fail(state, message) {
  if (state) state.failed = true;
  const banner = document.getElementById("scan-error");
  if (banner) {
    banner.hidden = false;
    banner.textContent = message;
  }
  const phase = document.getElementById("progress-phase");
  if (phase) phase.textContent = "Scan failed";
  const bar = document.querySelector(".bar");
  if (bar) bar.classList.remove("is-busy");
}

async function fetchJson(url) {
  const response = await fetch(url);
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = payload.detail || `Request failed (${response.status})`;
    throw new Error(typeof detail === "string" ? detail : "Request failed");
  }
  return payload;
}

function exportUrl(state, kind) {
  return withBase(`/api/scans/${state.id}/export.${kind}`);
}

function hostFilterLabel(name) {
  return { all: "All hosts", problems: "Problems", unreachable: "Unreachable", expiring: "Expiring" }[name];
}

function day(value) {
  return value ? String(value).slice(0, 10) : "—";
}

function formatWhen(value) {
  if (!value) return "";
  return String(value).replace("T", " ").replace("Z", " UTC");
}

bootHome();
bootScan();
