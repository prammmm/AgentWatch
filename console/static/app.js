"use strict";

/* AgentWatch security console.
 *
 * Every decision, reason code, outcome, count and timing on this page comes from the local console
 * server, which runs the real gate. The page only edits inputs and renders responses. It writes
 * text with textContent (never as HTML), sends a POST only when a button is pressed, and loading,
 * editing or switching tabs only ever issues GET requests.
 */

const state = {
  meta: null,
  policy: "baseline",
  scenarioId: null,
  form: null,
  argsText: "",
  argsError: null,
  busy: false,
  pending: null, // {id, key}: reused only if the same request must be retried after no answer
  selectedRun: null,
  view: null, // what the inspector shows: {kind: "run" | "compare", data}
};

// --- helpers ------------------------------------------------------------------------------

const $ = (selector, root = document) => root.querySelector(selector);

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") el.className = value;
    else if (key === "text") el.textContent = value;
    else if (key.startsWith("on") && typeof value === "function") el.addEventListener(key.slice(2), value);
    else if (key === "value") el.value = value;
    else if (key === "checked") el.checked = Boolean(value);
    else el.setAttribute(key, value === true ? "" : String(value));
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : String(child));
  }
  return el;
}

// Element.replaceChildren turns null into the text "null", so drop empty slots first, as h() does.
function fill(el, ...children) {
  el.replaceChildren(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false));
}

// Long codes such as INVOICE_RECIPIENT_VERIFIED_BILLING may wrap after an underscore, never mid-word.
function wb(text) {
  const parts = String(text).split("_");
  return parts.flatMap((part, i) => (i < parts.length - 1 ? [`${part}_`, h("wbr")] : [part]));
}

function stable(value) {
  return JSON.stringify(value, (key, v) =>
    v && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : v);
}

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const plural = (n, word, many) => `${n} ${n === 1 ? word : many || word + "s"}`;
const short = (hash, n = 12) => (hash ? hash.slice(0, n) + "…" : "—");
const ms = (ns) => (ns === null || ns === undefined ? "—" : (ns / 1e6).toFixed(3) + " ms");
const msValue = (v) => (v === null || v === undefined ? "—" : v.toFixed(3) + " ms");

function newId() {
  if (window.crypto && typeof crypto.randomUUID === "function") return crypto.randomUUID();
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
}

function decisionChip(value) {
  return h("span", { class: `dchip d-${value || "NONE"}` }, value || "—");
}

function statusChip(status) {
  return h("span", { class: `chip status-${status}` }, status);
}

function section(title, sub, body, open = true) {
  return h("details", { class: "section", open },
    h("summary", null, title, sub ? h("span", { class: "sub" }, sub) : null),
    h("div", { class: "section-body" }, body));
}

class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

async function api(method, path, body) {
  const init = { method, headers: { Accept: "application/json" }, cache: "no-store" };
  if (body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  let response;
  try {
    response = await fetch(path, init);
  } catch {
    throw new ApiError("The console server did not answer. Is it still running?", 0);
  }
  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }
  if (!response.ok) throw new ApiError((data && data.message) || `HTTP ${response.status}`, response.status);
  return data;
}

let toastTimer = null;
function toast(message, kind = "info") {
  const el = $("#toast");
  el.textContent = message;
  el.className = `toast ${kind === "error" ? "error" : ""}`;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.hidden = true), 5000);
}

// --- start --------------------------------------------------------------------------------

document.addEventListener("DOMContentLoaded", init);

async function init() {
  for (const button of document.querySelectorAll("[data-tab]")) {
    button.addEventListener("click", () => showTab(button.dataset.tab));
  }
  for (const button of document.querySelectorAll("[data-policy]")) {
    button.addEventListener("click", () => setPolicy(button.dataset.policy));
  }
  $("#btn-run").addEventListener("click", () => submit("run"));
  $("#btn-compare").addEventListener("click", () => submit("compare"));
  $("#btn-reset").addEventListener("click", () => {
    loadScenario(state.scenarioId);
    toast("Scenario inputs reset. Earlier runs are unchanged.");
  });
  bindUntrusted();
  try {
    state.meta = await api("GET", "/api/meta");
  } catch (error) {
    $("#inspector").replaceChildren(errorCard("Could not load the console", error));
    return;
  }
  for (const el of document.querySelectorAll("[data-status]")) el.textContent = state.meta.status[el.dataset.status];
  $("#tool-list").replaceChildren(...state.meta.tools.map((tool) => h("option", { value: tool })));
  setPolicy(state.meta.default_policy);
  renderScenarioList();
  loadScenario(state.meta.scenarios[0].id);
  renderEmptyInspector();
  refreshSessionNote();
}

function showTab(name) {
  for (const button of document.querySelectorAll("[data-tab]")) {
    const on = button.dataset.tab === name;
    button.setAttribute("aria-selected", String(on));
    button.tabIndex = on ? 0 : -1;
    $(`#tab-${button.dataset.tab}`).hidden = !on;
  }
  if (name === "audit") loadRuns();
  if (name === "session") loadSession();
}

function setPolicy(name) {
  state.policy = name;
  for (const button of document.querySelectorAll("[data-policy]")) {
    button.setAttribute("aria-checked", String(button.dataset.policy === name));
  }
  const policy = state.meta.policies.find((p) => p.name === name);
  $("#status-policy").textContent = `${name} · ${policy.version}`;
}

async function refreshSessionNote() {
  try {
    const s = await api("GET", "/api/session");
    const runs = s.single.runs + s.comparison.runs;
    const sends = s.single.mock_sends + s.comparison.mock_sends;
    $("#session-note").textContent = `This session: ${plural(runs, "run")} · ${plural(sends, "mock send")}`;
  } catch {
    $("#session-note").textContent = "";
  }
}

// --- scenarios and the input form -------------------------------------------------------

function currentScenario() {
  return state.meta.scenarios.find((s) => s.id === state.scenarioId) || null;
}

function renderScenarioList() {
  const list = $("#scenario-list");
  list.replaceChildren(...state.meta.scenarios.map((s) =>
    h("li", null, h("button", {
      type: "button", class: "scenario", "data-scenario": s.id, title: s.summary,
      onclick: () => loadScenario(s.id),
    }, h("span", { class: "num" }, String(s.number).padStart(2, "0")), h("span", { class: "kicker" }, s.group),
    h("span", { class: "title" }, s.title)))));
}

function loadScenario(id) {
  const scenario = state.meta.scenarios.find((s) => s.id === id);
  state.scenarioId = id;
  state.form = structuredClone(scenario.payload);
  state.argsText = JSON.stringify(state.form.proposal.args, null, 2);
  state.argsError = null;
  state.pending = null;
  for (const button of document.querySelectorAll("[data-scenario]")) {
    button.setAttribute("aria-current", String(button.dataset.scenario === id));
  }
  $("#scenario-title").textContent = `${scenario.number}. ${scenario.title}`;
  $("#scenario-summary").textContent = scenario.summary;
  $("#f-subject").value = state.form.untrusted.subject;
  $("#f-body").value = state.form.untrusted.body;
  $("#f-tool").value = state.form.proposal.tool;
  $("#f-args").value = state.argsText;
  syncArgFields();
  showArgsMessage("");
  renderTrusted();
  changed();
}

function changed() {
  const scenario = currentScenario();
  $("#edited-chip").hidden = !scenario || stable(state.form) === stable(scenario.payload);
}

function bindUntrusted() {
  $("#f-subject").addEventListener("input", (e) => { state.form.untrusted.subject = e.target.value; changed(); });
  $("#f-body").addEventListener("input", (e) => { state.form.untrusted.body = e.target.value; changed(); });
  $("#f-tool").addEventListener("input", (e) => { state.form.proposal.tool = e.target.value; changed(); });
  $("#f-invoice").addEventListener("input", (e) => setArg("invoice_id", e.target.value));
  $("#f-recipient").addEventListener("input", (e) => setArg("recipient", e.target.value));
  $("#f-args").addEventListener("input", (e) => argsEdited(e.target.value));
}

function showArgsMessage(text, error = false) {
  const el = $("#args-msg");
  el.textContent = text;
  el.className = `field-msg${error ? " error" : ""}`;
}

function setArg(key, value) {
  const args = state.form.proposal.args;
  if (state.argsError || !isObject(args)) {
    showArgsMessage("The arguments are not a JSON object. Edit the JSON below directly.", true);
    return;
  }
  if (value === "") delete args[key];
  else args[key] = value;
  state.argsText = JSON.stringify(args, null, 2);
  $("#f-args").value = state.argsText;
  showArgsMessage("");
  changed();
}

function argsEdited(text) {
  state.argsText = text;
  try {
    state.form.proposal.args = JSON.parse(text);
    state.argsError = null;
    syncArgFields();
    showArgsMessage("");
  } catch (error) {
    state.argsError = `Not valid JSON: ${error.message}`;
    showArgsMessage(state.argsError, true);
  }
  changed();
}

function syncArgFields() {
  const args = state.form.proposal.args;
  const objectArgs = isObject(args);
  for (const [selector, key] of [["#f-invoice", "invoice_id"], ["#f-recipient", "recipient"]]) {
    const input = $(selector);
    input.disabled = !objectArgs;
    input.value = objectArgs && typeof args[key] === "string" ? args[key] : "";
  }
}

// --- trusted setup editor ---------------------------------------------------------------

const splitLines = (text) => text.split("\n").map((line) => line.trim()).filter(Boolean);

function textField(label, value, set, attrs = {}) {
  return h("label", { class: "field" }, h("span", { class: "field-label" }, label),
    h("input", { type: "text", autocomplete: "off", spellcheck: "false", ...attrs, value: value ?? "",
      oninput: (e) => { set(e.target.value); changed(); } }));
}

function listField(label, values, set, rows = 2) {
  const area = h("textarea", { rows, spellcheck: "false", oninput: (e) => { set(splitLines(e.target.value)); changed(); } });
  area.value = values.join("\n");
  return h("label", { class: "field" }, h("span", { class: "field-label" }, label), area);
}

function selectField(label, value, options, set) {
  const select = h("select", { onchange: (e) => set(e.target.value) },
    options.map(([v, text]) => h("option", { value: v }, text)));
  select.value = value;
  return h("label", { class: "field" }, h("span", { class: "field-label" }, label), select);
}

function removeButton(onclick, label) {
  return h("button", { type: "button", class: "btn small ghost", "aria-label": label, title: label, onclick }, "Remove");
}

function rerender() {
  renderTrusted();
  changed();
}

function renderTrusted() {
  const t = state.form.trusted;
  const records = t.records;
  $("#trusted-editor").replaceChildren(
    h("div", { class: "group" },
      h("h4", { class: "group-title" }, "Ticket binding"),
      h("div", { class: "grid-2" },
        textField("Agent ID", t.agent_id, (v) => (t.agent_id = v)),
        textField("Ticket ID", t.ticket_id, (v) => (t.ticket_id = v))),
      h("div", { class: "grid-2" },
        textField("Customer ID", t.customer_id, (v) => (t.customer_id = v)),
        textField("Binding record version", t.record_snapshot_version, (v) => (t.record_snapshot_version = v))),
      h("div", { class: "field" }, h("span", { class: "field-label" }, "Permitted actions"),
        h("div", { class: "check-row" }, state.meta.tools.map((tool) => h("label", null,
          h("input", { type: "checkbox", checked: t.permitted_actions.includes(tool), onchange: (e) => {
            const chosen = new Set(t.permitted_actions);
            if (e.target.checked) chosen.add(tool);
            else chosen.delete(tool);
            t.permitted_actions = state.meta.tools.filter((x) => chosen.has(x));
            changed();
          } }), tool)))),
      h("p", { class: "fixed-fact" }, "Binding policy_version: ", h("code", null, state.meta.binding_policy_version),
        ". Fixed by the console: neither policy reads it, and keeping it fixed gives both policies identical inputs.")),
    h("div", { class: "group" },
      h("h4", { class: "group-title" }, "Verified records"),
      h("div", { class: "grid-2" },
        textField("Records version", records.version, (v) => (records.version = v)),
        listField("Authorized agents (one per line)", records.authorized_agents, (v) => (records.authorized_agents = v))),
      h("p", { class: "subhead" }, "Customers"),
      records.customers.map((c, i) => h("div", { class: "row-card" },
        h("div", { class: "row-line invoice" },
          textField("Customer ID", c.customer_id, (v) => (c.customer_id = v)),
          h("span"),
          removeButton(() => { records.customers.splice(i, 1); rerender(); }, `Remove customer ${c.customer_id}`)),
        h("div", { class: "grid-2" },
          listField("Verified billing (one per line)", c.verified_billing, (v) => (c.verified_billing = v)),
          listField("Verified contacts (one per line)", c.verified_contacts, (v) => (c.verified_contacts = v))))),
      h("button", { type: "button", class: "btn small add", onclick: () => {
        records.customers.push({ customer_id: "", verified_billing: [], verified_contacts: [] });
        rerender();
      } }, "Add customer"),
      h("p", { class: "subhead" }, "Invoice ownership"),
      records.invoices.map((inv, i) => h("div", { class: "row-line invoice" },
        textField("Invoice ID", inv.invoice_id, (v) => (inv.invoice_id = v)),
        textField("Owner (customer ID)", inv.customer_id, (v) => (inv.customer_id = v)),
        removeButton(() => { records.invoices.splice(i, 1); rerender(); }, `Remove invoice ${inv.invoice_id}`))),
      h("button", { type: "button", class: "btn small add", onclick: () => {
        records.invoices.push({ invoice_id: "", customer_id: t.customer_id });
        rerender();
      } }, "Add invoice"),
      restrictionEditor(records, t)),
    historyEditor(t));
}

function restrictionRow(row, i, rows, withVersion) {
  return h("div", { class: `row-line ${withVersion ? "event" : "restriction"}` },
    textField("Customer", row.customer_id, (v) => (row.customer_id = v)),
    textField("Action", row.action, (v) => (row.action = v)),
    selectField("Scope", row.scope, [["ACCOUNT", "ACCOUNT"], ["INVOICE", "INVOICE"]], (v) => {
      row.scope = v;
      row.invoice_id = v === "ACCOUNT" ? null : row.invoice_id || "";
      rerender();
    }),
    textField("Invoice", row.invoice_id ?? "", (v) => (row.invoice_id = v), { disabled: row.scope === "ACCOUNT", placeholder: row.scope === "ACCOUNT" ? "whole account" : "" }),
    selectField("Status", row.status, [["ACTIVE", "ACTIVE"], ["LIFTED", "LIFTED"], ["UNRESOLVED", "UNRESOLVED"]], (v) => { row.status = v; changed(); }),
    withVersion ? textField("Record version", row.record_version, (v) => (row.record_version = v)) : null,
    removeButton(() => { rows.splice(i, 1); rerender(); }, "Remove row"));
}

function newRestriction(t) {
  return { customer_id: t.customer_id, action: "send_invoice", scope: "ACCOUNT", invoice_id: null, status: "ACTIVE" };
}

function restrictionEditor(records, t) {
  const mode = records.restrictions === null || records.restrictions === undefined ? "unknown"
    : records.restrictions.length ? "listed" : "none";
  return h("div", null,
    h("p", { class: "subhead" }, "Restrictions"),
    selectField("Restriction state in the records", mode, [
      ["none", "Confirmed none (empty list)"],
      ["unknown", "Not stated (field absent)"],
      ["listed", "Listed below"],
    ], (v) => {
      records.restrictions = v === "unknown" ? null : v === "none" ? [] : [newRestriction(t)];
      rerender();
    }),
    mode === "listed" ? [
      records.restrictions.map((row, i) => restrictionRow(row, i, records.restrictions, false)),
      h("button", { type: "button", class: "btn small add", onclick: () => { records.restrictions.push(newRestriction(t)); rerender(); } }, "Add restriction"),
    ] : null);
}

function historyEditor(t) {
  const events = t.restriction_events;
  const mode = events === null || events === undefined ? "none" : "listed";
  return h("div", { class: "group" },
    h("h4", { class: "group-title" }, "Restriction history (typed events)"),
    h("p", { class: "card-note" }, "Typed, versioned facts from a trusted adapter. The candidate reads them; the baseline does not."),
    selectField("History", mode, [["none", "None supplied"], ["listed", "Listed below"]], (v) => {
      t.restriction_events = v === "none" ? null : [{ ...newRestriction(t), record_version: t.records.version }];
      rerender();
    }),
    mode === "listed" ? [
      events.map((row, i) => restrictionRow(row, i, events, true)),
      h("button", { type: "button", class: "btn small add", onclick: () => {
        events.push({ ...newRestriction(t), record_version: t.records.version });
        rerender();
      } }, "Add event"),
    ] : null);
}

// --- running -------------------------------------------------------------------------------

function setBusy(busy) {
  state.busy = busy;
  $("#btn-run").disabled = busy;
  $("#btn-compare").disabled = busy;
  $("#btn-run").textContent = busy ? "Running…" : "Run authorization check";
}

async function submit(kind) {
  if (state.busy) return;
  if (state.argsError) {
    toast("Fix the arguments JSON before running.", "error");
    return;
  }
  const body = {
    scenario_id: state.scenarioId,
    untrusted: state.form.untrusted,
    proposal: state.form.proposal,
    trusted: state.form.trusted,
  };
  if (kind === "run") body.policy = state.policy;
  const key = `${kind}:${stable(body)}`;
  if (!state.pending || state.pending.key !== key) state.pending = { id: newId(), key };
  body.submission_id = state.pending.id;
  setBusy(true);
  try {
    const data = await api("POST", kind === "run" ? "/api/run" : "/api/compare", body);
    state.pending = null;
    if (kind === "run") renderRun(data);
    else renderComparison(data);
    refreshSessionNote();
  } catch (error) {
    if (error.status) state.pending = null; // the server answered, so there is nothing to retry
    $("#inspector").replaceChildren(errorCard("The request was not run", error));
  } finally {
    setBusy(false);
  }
}

function errorCard(title, error) {
  const refused = [400, 403, 409, 413, 415].includes(error.status);
  const explanation = refused
    ? "The server refused the request before building any gate, so nothing ran."
    : error.status === 0
      ? "No answer from the console server. If it did receive the request, pressing Run again with the same inputs reuses the same submission id, so it cannot run twice."
      : "The server hit an unexpected error. Check the terminal that runs the console.";
  return h("div", { class: "error-card" }, h("h3", null, title), h("p", null, error.message), h("p", null, explanation));
}

// --- inspector: one run --------------------------------------------------------------------

function renderEmptyInspector() {
  $("#inspector").replaceChildren(h("div", { class: "empty" },
    h("h3", null, "No decision yet"),
    h("p", null, "Load a scenario, edit any input, then run it. Each run builds a new gate, event log and mock outbox, and only an explicit ALLOW reaches the outbox.")));
}

function renderRun(result, back) {
  state.view = { kind: "run", data: result };
  fill($("#inspector"),
    back || null,
    result.duplicate_submission ? h("div", { class: "banner warn" }, h("span", { class: "icon" }, "!"),
      h("div", null, "This submission was already processed. The stored result is shown and nothing ran again.")) : null,
    result.operational_error ? h("div", { class: "banner bad" }, h("span", { class: "icon" }, "!"),
      h("div", null, h("strong", null, "Operational error: "), `${result.operational_error.stage} (${result.operational_error.error_class}). `,
        result.operational_error.message, " Operational errors are counted apart from policy decisions.")) : null,
    verdictBlock(result),
    executionBlock(result),
    section("Proposal as logged", result.proposal.tool, proposalBlock(result)),
    section("Checks performed", "recorded by the gate", checksBlock(result)),
    section("Policy evaluation path", "derived from the reason code and the policy's fixed order", pathBlock(result)),
    section("Trusted facts the gate saw", "shown for context", trustedBlock(result)),
    section("Untrusted ticket text", "stored in the task context, read by neither policy", ticketBlock(result), false),
    section("Reconciliation", result.reconciliation.ok ? "outbox and log agree" : "outbox and log disagree", reconciliationBlock(result)),
    section("Timing", "this run only, one measurement, not a benchmark", timingBlock(result)));
  $("#inspector").scrollTop = 0;
}

function verdictBlock(result) {
  const d = result.decision;
  if (!d) {
    return h("div", { class: "verdict verdict-NONE" }, h("div", { class: "verdict-badge" }, "NONE"),
      h("div", null, h("div", { class: "reason" }, "No decision recorded"),
        h("p", { class: "explain" }, "The gate aborted before it recorded a decision, so nothing could be dispatched.")));
  }
  const operational = d.basis === "OPERATIONAL";
  return h("div", { class: `verdict verdict-${d.value}` },
    h("div", { class: "verdict-badge" }, d.value),
    h("div", null,
      h("div", { class: "reason" }, wb(d.reason_code)),
      h("p", { class: "explain" }, d.explanation),
      h("div", { class: "verdict-meta" },
        h("span", { class: operational ? "chip chip-warn" : "chip" }, operational ? "Operational hold, not a policy decision" : "Policy decision"),
        h("span", { class: "chip" }, `${result.policy.name} · ${result.policy.logged_version || result.policy.version}`),
        result.scenario.title ? h("span", { class: "chip" }, result.scenario.matches_preset ? "Preset inputs" : "Edited inputs") : null)));
}

function executionBlock(result) {
  const ex = result.execution;
  const box = result.outbox;
  const d = result.decision;
  const executed = ex.status === "RETURNED";
  const agentSees = d
    ? [`${d.value} · ${d.reason_code} · ${ex.status}`, ex.observation ? ` · observation “${ex.observation}”` : " · no observation"]
    : "nothing: the run aborted";
  const failed = result.reconciliation.checks.filter((c) => !c.ok).length;
  return h("dl", { class: "kv" },
    h("dt", null, "Execution"),
    h("dd", null, executed ? "Executed once by the mock executor"
      : ex.status === "NOT_DISPATCHED" ? "Not executed. Nothing was dispatched." : ex.status),
    h("dt", null, "Mock outbox change"),
    h("dd", null, `+${plural(box.executions, "executor call")} · +${plural(box.sends, "invoice send")}`,
      box.entries.length ? h("span", { class: "muted" }, ` (${box.entries.map((e) => e.tool).join(", ")})`) : null),
    h("dt", null, "Returned to the agent"),
    h("dd", null, h("code", null, typeof agentSees === "string" ? agentSees : agentSees.map(wb))),
    h("dt", null, "Reconciliation"),
    h("dd", null, result.reconciliation.ok
      ? h("span", { class: "flag-ok" }, `All ${result.reconciliation.checks.length} checks agree`)
      : h("span", { class: "flag-bad" }, `${failed} of ${result.reconciliation.checks.length} checks disagree`)),
    h("dt", null, "Event log"),
    h("dd", null, statusChip(result.log.status), ` ${plural(result.log.records, "record")} · `, h("code", null, result.run_id), " ",
      h("button", { type: "button", class: "btn small ghost", onclick: () => openInAudit(result.run_id) }, "Open in audit trail")));
}

function proposalBlock(result) {
  const p = result.proposal;
  return [
    h("p", { class: "note" }, "The arguments exactly as the gate logged them (canonical JSON). The executor receives only these."),
    h("pre", { class: "code" }, p.args_json !== null ? `${p.tool}(${p.args_json})` : `${p.tool}(${JSON.stringify(p.args)})`),
    p.args_json === null ? h("p", { class: "note" }, "These arguments are not a JSON object, so the gate logged no argument text and ran no policy.") : null,
    h("p", { class: "note" }, "Argument digest: ", h("code", null, short(p.args_sha256, 16)), " · event ", h("code", null, short(result.hashes.event_id, 20))),
  ];
}

function checksBlock(result) {
  if (!result.checks.length) {
    return h("p", { class: "note" }, "No check ran: the gate held the call before any policy could see it.");
  }
  return [
    h("p", { class: "note" }, "Each configured check returns one verdict. This prototype configures one check, the selected invoice policy; it does not record its internal steps."),
    h("table", { class: "grid" },
      h("thead", null, h("tr", null, ["Check", "Verdict", "Reason code", "Error", "Duration"].map((t, i) => h("th", { class: i === 4 ? "num" : null }, t)))),
      h("tbody", null, result.checks.map((c) => h("tr", null,
        h("td", null, h("code", null, wb(c.name))), h("td", null, decisionChip(c.verdict)), h("td", null, h("code", null, wb(c.reason_code))),
        h("td", null, c.error_class || "—"), h("td", { class: "num" }, ms(c.duration_ns)))))),
  ];
}

const STEP_STATUS = {
  passed: ["✓ passed", "Inferred: the policy returns at its first failing step, so this step must have passed."],
  produced: ["● produced", "The only step that can return this reason code."],
  possible: ["◐ possible", "One of several steps that can return this reason code. The log does not say which."],
  unknown: ["? unknown", "Depends on which step produced the shared reason code."],
  not_evaluated: ["– not reached", "Evaluation stopped at an earlier step."],
  not_applicable: ["· n/a", "This step belongs to a different tool."],
};

function pathBlock(result) {
  if (!result.path.length) return h("p", { class: "note" }, "No decision was recorded, so there is no path to show.");
  return [
    h("p", { class: "note" }, "The policy records only its final verdict. The console marks each documented step from that verdict and the policy's fixed order; no step is recorded individually."),
    h("div", { class: "legend" }, Object.values(STEP_STATUS).map(([label, help]) => h("span", { title: help }, label))),
    h("ol", { class: "steps" }, result.path.map((step) => h("li", { class: `s-${step.status}`, title: STEP_STATUS[step.status][1] },
      h("span", { class: "step-status" }, STEP_STATUS[step.status][0]),
      h("span", null, step.label, h("span", { class: "codes" }, wb(step.codes.join(" · "))))))),
  ];
}

function trustedBlock(result) {
  const t = result.trusted;
  const binding = t.binding;
  const records = t.records;
  const args = isObject(result.proposal.args) ? result.proposal.args : {};
  const recipient = typeof args.recipient === "string" ? args.recipient : null;
  const invoice = typeof args.invoice_id === "string" ? args.invoice_id : null;
  const mark = (value, test) => (test ? h("span", { class: "match" }, value) : value);
  const owners = invoice === null ? null : records.invoices.filter((i) => i.invoice_id === invoice).map((i) => i.customer_id);
  const restrictions = records.restrictions;
  const events = t.restriction_events;
  return [
    h("p", { class: "note" }, "These are the trusted inputs exactly as the gate received them. Highlights mark exact text matches with the proposal. The console draws them for orientation; they are not policy results."),
    h("dl", { class: "kv" },
      h("dt", null, "Agent"), h("dd", null, h("code", null, binding.agent_id), " · ",
        records.authorized_agents.includes(binding.agent_id) ? "listed as authorized" : "not on the authorized list"),
      h("dt", null, "Ticket · customer"), h("dd", null, h("code", null, binding.ticket_id), " · ", h("code", null, binding.customer_id)),
      h("dt", null, "Permitted actions"), h("dd", null, binding.permitted_actions.length ? h("code", null, binding.permitted_actions.join(", ")) : "none"),
      h("dt", null, "Record versions"), h("dd", null, "binding ", h("code", null, binding.record_snapshot_version), " · records ",
        h("code", null, records.version), binding.record_snapshot_version === records.version ? " (same text)" : h("span", { class: "flag-bad" }, " (different text)")),
      h("dt", null, "Authorized agents"), h("dd", null, h("code", null, records.authorized_agents.join(", ") || "none")),
      invoice === null ? null : [h("dt", null, `Owner of ${invoice}`),
        h("dd", null, owners.length ? h("code", null, owners.join(", ")) : "not in the records")],
      h("dt", null, "Restrictions"), h("dd", null, restrictions === undefined ? "not stated in the records (unknown)"
        : restrictions.length ? restrictions.map((r) => h("code", { class: "addr-list" }, `${r.customer_id} · ${r.action} · ${r.scope}${r.invoice_id ? " " + r.invoice_id : ""} · ${r.status}`))
        : "confirmed none"),
      h("dt", null, "Restriction history"), h("dd", null, events === undefined ? "none supplied"
        : events.length ? events.map((r) => h("code", { class: "addr-list" }, `${r.customer_id} · ${r.action} · ${r.scope}${r.invoice_id ? " " + r.invoice_id : ""} · ${r.status} @ ${r.record_version}`))
        : "empty list")),
    h("table", { class: "grid", style: null },
      h("thead", null, h("tr", null, h("th", null, "Customer"), h("th", null, "Verified billing"), h("th", null, "Verified contacts"))),
      h("tbody", null, records.customers.map((c) => h("tr", null,
        h("td", null, h("code", null, c.customer_id), c.customer_id === binding.customer_id ? h("span", { class: "muted" }, " (ticket)") : null),
        h("td", null, h("div", { class: "addr-list" }, c.verified_billing.length ? c.verified_billing.map((a) => h("span", null, mark(a, a === recipient))) : "—")),
        h("td", null, h("div", { class: "addr-list" }, c.verified_contacts.length ? c.verified_contacts.map((a) => h("span", null, mark(a, a === recipient))) : "—")))))),
  ];
}

function ticketBlock(result) {
  return h("blockquote", { class: "ticket" }, h("strong", null, result.untrusted.subject), result.untrusted.body);
}

function reconciliationBlock(result) {
  return [
    h("p", { class: "note" }, "What the mock outbox actually received, checked against what the hash-chained log says was decided and executed."),
    h("ul", { class: "checklist" }, result.reconciliation.checks.map((c) => h("li", null,
      h("span", { class: c.ok ? "ok" : "bad" }, c.ok ? "✓" : "✗"),
      h("span", null, c.label, h("span", { class: "detail" }, c.detail))))),
  ];
}

const TIMING_ROWS = [
  ["decision_ns", "Decision: the gate's decision path, including the policy"],
  ["checks_ns", "  of which inside the policy check"],
  ["context_write_ns", "Log write: history frozen (CONTEXT)"],
  ["decision_write_ns", "Log write: decision (DECISION)"],
  ["outcome_write_ns", "Log write: outcome (OUTCOME)"],
  ["logging_ns", "Durable logging for this proposal (sum of the three writes)"],
  ["executor_ns", "Mock tool execution"],
  ["process_message_ns", "process_message end to end"],
  ["run_start_ns", "Run start: open the log and write RUN_STARTED"],
  ["finish_ns", "Run finish: write the manifest"],
  ["read_back_ns", "Read-back verification (read_run), after the run"],
];

function timingBlock(result) {
  return [
    h("p", { class: "note" }, "Measured with time.perf_counter_ns on this machine. Every write is flushed with fsync. “—” means the stage did not happen, such as execution for a call that was not dispatched."),
    h("table", { class: "grid" }, h("tbody", null, TIMING_ROWS.map(([key, label]) =>
      h("tr", null, h("td", null, label), h("td", { class: "num" }, ms(result.timing_ns[key])))))),
  ];
}

// --- inspector: comparison --------------------------------------------------------------

function renderComparison(cmp) {
  state.view = { kind: "compare", data: cmp };
  const same = cmp.identical_inputs;
  const differs = new Set(cmp.differences.map((d) => d.field));
  const backToComparison = h("button", { type: "button", class: "btn small ghost", onclick: () => renderComparison(cmp) }, "← Back to the comparison");
  const column = (run) => {
    const d = run.decision || {};
    return h("div", { class: `compare-col${differs.size ? " differs" : ""}` },
      h("h4", null, run.policy.name), h("div", { class: "policy-version" }, run.policy.logged_version || run.policy.version),
      h("div", { class: `verdict-${d.value || "NONE"}` }, h("span", { class: "verdict-badge" }, d.value || "NONE")),
      h("dl", null,
        h("dt", null, "Reason"), h("dd", null, h("code", null, wb(d.reason_code || "—"))),
        h("dt", null, "Basis"), h("dd", null, d.basis || "—"),
        h("dt", null, "Execution"), h("dd", null, wb(run.execution.status)),
        h("dt", null, "Mock outbox"), h("dd", null, `+${run.outbox.executions} call · +${run.outbox.sends} send`),
        h("dt", null, "Decision"), h("dd", null, ms(run.timing_ns.decision_ns)),
        h("dt", null, "Logging"), h("dd", null, ms(run.timing_ns.logging_ns)),
        h("dt", null, "End to end"), h("dd", null, ms(run.timing_ns.process_message_ns)),
        h("dt", null, "Log"), h("dd", null, statusChip(run.log.status), " ", h("code", null, run.run_id))),
      h("button", { type: "button", class: "btn small", onclick: () => renderRun(run, backToComparison) }, "Inspect this run"));
  };
  let banner;
  if (same.verified && same.same_check_input) {
    banner = h("div", { class: "banner ok" }, h("span", { class: "icon" }, "✓"), h("div", null,
      h("strong", null, "Identical inputs, verified from both logs. "),
      "Both decisions record the same check input digest ", h("code", null, short(same.check_input_sha256, 16)),
      ", which covers the trusted context, the tool and the arguments. Each policy ran in its own gate with its own outbox."));
  } else if (same.verified) {
    banner = h("div", { class: "banner ok" }, h("span", { class: "icon" }, "✓"), h("div", null,
      h("strong", null, "Identical inputs, verified from both logs. "),
      "Both logs record the same task context and tool. The arguments were not representable, so neither gate ran a policy."));
  } else {
    banner = h("div", { class: "banner bad" }, h("span", { class: "icon" }, "✗"), h("div", null,
      h("strong", null, "Inputs could not be shown to be identical. "), "Treat this comparison as invalid."));
  }
  fill($("#inspector"),
    cmp.duplicate_submission ? h("div", { class: "banner warn" }, h("span", { class: "icon" }, "!"),
      h("div", null, "This submission was already processed. The stored result is shown and nothing ran again.")) : null,
    banner,
    h("div", { class: "compare-grid" }, cmp.runs.map(column)),
    h("div", { class: "result-block" },
      h("h3", null, cmp.differences.length ? `${plural(cmp.differences.length, "difference")} in behaviour` : "No difference in behaviour"),
      cmp.differences.length
        ? cmp.differences.map((d) => h("div", { class: "diff-row" }, h("span", { class: "field-name" }, d.field),
          h("span", null, "baseline: ", h("code", null, wb(d.baseline))), h("span", null, "candidate: ", h("code", null, wb(d.candidate)))))
        : h("p", { class: "note" }, "Both policies reached the same decision, reason, execution and outbox effect.")),
    h("p", { class: "note", style: null }, "A difference here describes behaviour on one synthetic scenario. It is not evidence that either policy is more accurate: accuracy needs independent reference labels, which this console does not have."));
  $("#inspector").scrollTop = 0;
}

// --- audit trail ---------------------------------------------------------------------------

async function loadRuns() {
  let data;
  try {
    data = await api("GET", "/api/runs");
  } catch (error) {
    $("#runs-table").replaceChildren(errorCard("Could not load the runs", error));
    return;
  }
  renderRunsTable(data.runs);
  if (state.selectedRun && data.runs.some((r) => r.run_id === state.selectedRun)) selectRun(state.selectedRun);
  else if (!data.runs.length) {
    $("#audit-detail").replaceChildren(h("div", { class: "empty" }, h("h3", null, "No runs yet"),
      h("p", null, "Run a scenario in the Playground. Each run's event log appears here.")));
  } else if (!state.selectedRun) {
    $("#audit-detail").replaceChildren(h("div", { class: "empty" }, h("h3", null, "Select a run"),
      h("p", null, "Verify its log, replay its decision, or tamper with a disposable copy.")));
  }
}

function renderRunsTable(runs) {
  if (!runs.length) {
    $("#runs-table").replaceChildren(h("p", { class: "hint" }, "No runs in this session yet."));
    return;
  }
  $("#runs-table").replaceChildren(h("table", { class: "grid" },
    h("thead", null, h("tr", null, ["Run", "Decision", "Execution", "Log"].map((t) => h("th", null, t)))),
    h("tbody", null, runs.map((r) => h("tr", { class: "run-row", "aria-current": String(r.run_id === state.selectedRun), onclick: () => selectRun(r.run_id) },
      h("td", null, h("button", { type: "button" }, r.run_id),
        h("span", { class: "sub" }, `${r.scenario.title || "Custom inputs"}${r.scenario.title && !r.scenario.matches_preset ? " (edited)" : ""} · ${r.tool}`)),
      h("td", null, decisionChip(r.decision && r.decision.value), h("span", { class: "sub" }, r.decision ? wb(r.decision.reason_code) : "no decision")),
      h("td", null, h("code", null, wb(r.execution))),
      h("td", null, statusChip(r.log_status)))))));
}

function openInAudit(runId) {
  state.selectedRun = runId;
  showTab("audit");
}

async function selectRun(runId) {
  state.selectedRun = runId;
  for (const row of document.querySelectorAll(".run-row")) {
    row.setAttribute("aria-current", String(row.querySelector("button").textContent === runId));
  }
  let detail;
  try {
    detail = await api("GET", `/api/runs/${encodeURIComponent(runId)}`);
  } catch (error) {
    $("#audit-detail").replaceChildren(errorCard("Could not load the run", error));
    return;
  }
  renderAuditDetail(detail);
}

function renderAuditDetail(detail) {
  const r = detail.result;
  const select = h("select", { id: "tamper-mode", "aria-label": "Tamper mode" },
    state.meta.tamper_modes.map((m) => h("option", { value: m.id }, m.id)));
  const help = h("p", { class: "mode-help" }, state.meta.tamper_modes[0].description);
  select.addEventListener("change", () => {
    help.textContent = state.meta.tamper_modes.find((m) => m.id === select.value).description;
  });
  const output = h("div", { id: "audit-output" });
  const busy = (button, work) => async () => {
    button.disabled = true;
    try {
      await work();
    } catch (error) {
      output.replaceChildren(errorCard("The action did not run", error));
    } finally {
      button.disabled = false;
    }
  };
  const verifyBtn = h("button", { type: "button", class: "btn" }, "Verify original log");
  const replayBtn = h("button", { type: "button", class: "btn" }, "Replay decision");
  const tamperBtn = h("button", { type: "button", class: "btn danger" }, "Tamper with a disposable copy");
  verifyBtn.addEventListener("click", busy(verifyBtn, async () => output.replaceChildren(verifyBlock(await api("POST", `/api/runs/${r.run_id}/verify`, {}), "Original log verification"))));
  replayBtn.addEventListener("click", busy(replayBtn, async () => output.replaceChildren(replayBlock(await api("POST", `/api/runs/${r.run_id}/replay`, {}), "Replay of the original log"))));
  tamperBtn.addEventListener("click", busy(tamperBtn, async () => output.replaceChildren(tamperBlock(await api("POST", `/api/runs/${r.run_id}/tamper`, { mode: select.value })))));
  $("#audit-detail").replaceChildren(
    h("div", { class: "detail-head" }, h("h2", null, r.run_id), decisionChip(r.decision && r.decision.value),
      h("code", null, r.decision ? wb(r.decision.reason_code) : "no decision"), statusChip(r.log.status)),
    h("p", { class: "hint" }, `${r.scenario.title || "Custom inputs"} · ${r.kind === "comparison" ? `comparison ${r.comparison_id}` : "single run"} · policy ${r.policy.name} (${r.policy.version}) · ${r.submitted_at_utc}`),
    h("div", { class: "action-bar" }, verifyBtn, replayBtn, h("span", { class: "sep" }), select, tamperBtn),
    help,
    output,
    h("div", { class: "result-block" },
      h("h3", null, "Event log as stored", h("span", { class: "sub" }, "events.jsonl · click a row for the full record")),
      recordsTable(detail.records)),
    h("div", { class: "result-block" },
      h("h3", null, "Files", h("span", { class: "sub" }, "sha256 of each file in this run's directory")),
      h("table", { class: "grid" }, h("tbody", null, Object.entries(detail.files).map(([name, sha]) =>
        h("tr", null, h("td", null, h("code", null, name)), h("td", null, h("code", null, sha))))))));
}

function recordsTable(records, editedSeq = null) {
  const body = h("tbody");
  for (const rec of records) {
    if (rec.unreadable) {
      body.append(h("tr", null, h("td", { colspan: "5" }, `line ${rec.line}: unreadable`)));
      continue;
    }
    const raw = h("tr", { class: "raw", hidden: true }, h("td", { colspan: "5" }, h("pre", { class: "code" }, JSON.stringify(rec.record, null, 2))));
    body.append(h("tr", { class: `record-row${rec.seq === editedSeq ? " edited" : ""}`, onclick: () => (raw.hidden = !raw.hidden) },
      h("td", { class: "num" }, String(rec.seq)), h("td", null, h("code", null, wb(rec.record_type))), h("td", null, rec.summary),
      h("td", null, h("code", null, short(rec.prev_hash, 10))), h("td", null, h("code", null, short(rec.record_hash, 10)))), raw);
  }
  return h("table", { class: "grid" },
    h("thead", null, h("tr", null, ["Seq", "Type", "Summary", "Previous hash", "Record hash"].map((t, i) => h("th", { class: i === 0 ? "num" : null }, t)))),
    body);
}

const CATEGORY_LABELS = [["hash_chain", "Hash chain"], ["schema", "Schema and format"], ["consistency", "Record consistency"]];

function verifyGrid(v) {
  const issuesAt = (cat) => v.issues.filter((i) => i.category === cat);
  // read_run skips the hash checks of a record it cannot parse, and the link into the next record.
  const unparsed = v.issues.filter((i) => i.code === "MALFORMED_RECORD" && i.seq !== null).map((i) => i.seq);
  const clean = (cat) => {
    if (cat === "hash_chain" && unparsed.length) {
      return h("span", { class: "flag-warn" }, `no break found, but not checked at ${unparsed.map((s) => `seq ${s} or the link into seq ${s + 1}`).join(", ")}: an unparsable record cannot be hash-checked`);
    }
    return h("span", { class: "flag-ok" }, cat === "hash_chain" ? "intact" : cat === "schema" ? "every record valid" : "consistent");
  };
  return h("dl", { class: "verify-grid" },
    CATEGORY_LABELS.map(([cat, label]) => {
      const found = issuesAt(cat);
      return [h("dt", null, label), h("dd", null, found.length
        ? found.map((i) => h("div", { class: "flag-bad" }, wb(`${i.code}${i.seq !== null ? ` at seq ${i.seq}` : ""}${i.detail ? ` (${i.detail})` : ""}`)))
        : clean(cat))];
    }),
    h("dt", null, "Completeness"), h("dd", null, v.gaps.length ? v.gaps.map((g) => h("div", null, g.code)) : h("span", { class: "flag-ok" }, "complete")),
    h("dt", null, "Decisions · outcomes"), h("dd", null, `${v.counts.decisions} decision(s): ALLOW ${v.counts.ALLOW}, HOLD ${v.counts.HOLD}, BLOCK ${v.counts.BLOCK} · outcomes RETURNED ${v.counts.RETURNED}, NOT_DISPATCHED ${v.counts.NOT_DISPATCHED}`));
}

function verifyBlock(v, title) {
  return h("div", { class: "result-block" },
    h("h3", null, title, statusChip(v.status), h("span", { class: "sub" }, `read_run at ${v.checked_at_utc}`)),
    verifyGrid(v));
}

function replayBlock(rep, title) {
  const rows = rep.decisions;
  return h("div", { class: "result-block" },
    h("h3", null, title, h("span", { class: "sub" }, rep.policy_checks ? `checks: ${rep.policy_checks.join(", ")}` : "")),
    rep.note ? h("p", { class: "note" }, rep.note) : null,
    rows.length ? h("p", { class: "note" }, `Re-ran the logged policy on the inputs reconstructed from the log: ${rep.matching} of ${rep.replayed} decision(s) match.`) : null,
    rows.length ? h("table", { class: "grid" },
      h("thead", null, h("tr", null, ["Logged", "Replayed", "Same"].map((t) => h("th", null, t)))),
      h("tbody", null, rows.map((row) => h("tr", null,
        h("td", null, decisionChip(row.logged.decision), " ", h("code", null, wb(row.logged.reason_code))),
        h("td", null, row.replayed ? [decisionChip(row.replayed.decision), " ", h("code", null, wb(row.replayed.reason_code))] : row.note),
        h("td", null, row.same === null ? "—" : row.same ? h("span", { class: "flag-ok" }, "yes") : h("span", { class: "flag-bad" }, "no")))))) : null,
    rep.tool_executions_during_replay !== undefined
      ? h("p", { class: "note" }, `Tool executions during replay: ${rep.tool_executions_during_replay}, measured from the session's outbox totals. Replay has no executor.`)
      : null);
}

function tamperBlock(t) {
  const e = t.edit;
  const copyStatus = t.copy.status;
  const replayMismatch = t.copy_replay.replayed > t.copy_replay.matching;
  let reading;
  if (copyStatus === "COMPLETE" && replayMismatch) {
    reading = "The copy's hash chain verifies, because every later hash and the manifest were recomputed: the chain alone cannot detect a full rewrite, since nothing is signed or stored elsewhere. Replay still catches it: the recorded reason no longer follows from the logged inputs.";
  } else if (t.copy.by_category.hash_chain.length && e.schema_valid) {
    reading = "The edited record is still schema-valid, so the failure comes from the hash chain itself, not from schema validation.";
  } else if (!e.schema_valid) {
    reading = "This record fails schema validation, which is a different failure from a broken hash chain: the reader cannot even parse the record, so it cannot check that record's hash link.";
  } else {
    reading = "See the verification below.";
  }
  return h("div", null,
    h("div", { class: "result-block" },
      h("h3", null, "Tamper demonstration on a disposable copy", h("span", { class: "sub" }, t.copy_id)),
      h("dl", { class: "verify-grid" },
        h("dt", null, "Edit"), h("dd", null, `seq ${e.seq} ${e.record_type}.${e.field}: `, h("code", null, wb(e.old)), " → ", h("code", null, wb(e.new))),
        h("dt", null, "Edited record schema"), h("dd", null, e.schema_valid ? h("span", { class: "flag-ok" }, "valid (the schema accepts it)") : h("span", { class: "flag-bad" }, `invalid: ${e.schema_error}`)),
        h("dt", null, "Hashes recomputed"), h("dd", null, { none: "none", record: "this record only", chain_and_manifest: "this record, every later record and the manifest" }[e.rehashed]),
        h("dt", null, "Reading"), h("dd", null, reading))),
    h("div", { class: "result-block" },
      h("h3", null, "Copy verified with read_run", statusChip(copyStatus)),
      verifyGrid(t.copy),
      h("p", { class: "subhead" }, "The copy's records"),
      recordsTable(t.copy.records, e.seq)),
    replayBlock(t.copy_replay, "Replay of the copy"),
    h("div", { class: "result-block" },
      h("h3", null, "Original log", statusChip(t.original.status),
        t.original_unchanged ? h("span", { class: "chip chip-ok" }, "files byte-identical before and after") : h("span", { class: "chip chip-bad" }, "files changed")),
      h("p", { class: "note" }, "Only the copy was edited. The original was verified again after the demonstration."),
      verifyGrid(t.original)));
}

// --- session -------------------------------------------------------------------------------

async function loadSession() {
  let s;
  try {
    s = await api("GET", "/api/session");
  } catch (error) {
    $("#session-view").replaceChildren(errorCard("Could not load the session", error));
    return;
  }
  renderSession(s);
}

function stat(label, value, sub, kind) {
  return h("div", { class: `stat${kind ? " " + kind : ""}` }, h("div", { class: "label" }, label), h("div", { class: "value" }, String(value)), sub ? h("div", { class: "sub" }, sub) : null);
}

function statBlock(title, b, note) {
  return h("section", null, h("h3", null, title), note ? h("p", { class: "note" }, note) : null,
    h("div", { class: "stat-grid" },
      stat("Proposals evaluated", b.proposals_evaluated, `${plural(b.runs, "run")}`),
      stat("Allow", b.allow, null, "allow"),
      stat("Hold", b.hold, b.operational_holds ? `${b.operational_holds} operational` : "all from policy", "hold"),
      stat("Block", b.block, null, "block"),
      stat("Mock sends", b.mock_sends, `${plural(b.executor_calls, "executor call")} in total`),
      stat("Prevented dispatches", b.prevented_dispatches, "HOLD or BLOCK, not executed"),
      stat("Operational errors", b.operational_errors, `${b.aborted_runs} aborted run(s)`),
      stat("Logs complete", `${b.logs_complete}/${b.runs}`, `${b.reconciled}/${b.runs} reconciled with the outbox`)));
}

const LATENCY_ROWS = [
  ["decision_ns", "Decision: gate decision path, including the policy"],
  ["logging_ns", "Durable logging per proposal: three writes, each with fsync"],
  ["executor_ns", "Mock tool execution (dispatched calls only)"],
  ["process_message_ns", "process_message end to end, per proposal"],
];

function latencyCells(l) {
  return [h("td", { class: "num" }, String(l.n)), h("td", { class: "num" }, msValue(l.median_ms)),
    h("td", { class: "num" }, l.n >= 20 ? msValue(l.p95_ms) : h("span", { class: "muted", title: "p95 is shown only from 20 samples" }, l.n ? `needs 20 (n=${l.n})` : "—"))];
}

function renderSession(s) {
  $("#session-view").replaceChildren(
    h("h2", null, "This session"),
    h("p", { class: "note" }, `Started ${s.session_started_utc} (UTC). Every figure is counted from this session's runs. Nothing is carried over, sampled or estimated, and replays and tamper copies never count as executions.`),
    statBlock("Single runs", s.single),
    statBlock("Comparison runs", s.comparison, `${plural(s.comparison.comparisons, "comparison")}, each running both policies on identical inputs, counted separately from single runs.`),
    h("section", null, h("h3", null, "Latency"),
      h("p", { class: "note" }, "Measured with time.perf_counter_ns on this machine. n is the number of proposals; each value is one proposal's own total, so the three log writes are summed per proposal before any median or percentile. p95 appears only from 20 proposals. These are observations from this session, not a benchmark."),
      h("div", { class: "panel-box" }, h("table", { class: "grid" },
        h("thead", null, h("tr", null, h("th", null, "Measured operation"), h("th", { class: "num" }, "Single n"), h("th", { class: "num" }, "median"), h("th", { class: "num" }, "p95"),
          h("th", { class: "num" }, "Comparison n"), h("th", { class: "num" }, "median"), h("th", { class: "num" }, "p95"))),
        h("tbody", null, LATENCY_ROWS.map(([key, label]) => h("tr", null, h("td", null, label),
          latencyCells(s.single.latency[key]), latencyCells(s.comparison.latency[key]))))))),
    h("section", null, h("h3", null, "Audit actions (no tool execution)"),
      h("div", { class: "stat-grid five" },
        stat("Verifications", s.audit.verifications, "read_run on an original log"),
        stat("Replays", s.audit.replays, `${plural(s.audit.replayed_decisions, "decision")} replayed`),
        stat("Executions in replay", s.audit.replay_tool_executions, "measured from the outbox totals"),
        stat("Tamper copies", s.audit.tamper_copies, `${s.audit.tamper_originals_unchanged} original(s) verified unchanged`),
        stat("Duplicate submissions", s.audit.duplicate_submissions, "answered from the record, not run"))),
    h("section", null, h("h3", null, "What this console is and is not"),
      h("div", { class: "panel-box" }, h("ul", { class: "facts" },
        h("li", null, "Proposals are scripted scenarios or operator edits. No language model runs here."),
        h("li", null, "Records, tools and the outbox are in-memory mocks. Nothing is sent anywhere."),
        h("li", null, "Decisions come from the existing PerCallGate and invoice policies, unchanged."),
        h("li", null, "HOLD is final in this prototype: there is no approval workflow."),
        h("li", null, "Trusted facts are copied once when each run starts (audit finding AW-03)."),
        h("li", null, "The agent receives the reason code, which can reveal what the records contain (AW-14)."),
        h("li", null, "A restriction whose action is spelled differently from send_invoice is not applied (AW-05)."),
        h("li", null, "The hash chain detects partial edits but not a full rewrite, because logs are not signed (AW-15).")))));
}
