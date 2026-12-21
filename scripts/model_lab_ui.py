"""Admin training workspace and a narrow, authenticated loopback sidecar bridge.

This module never starts inference or searches directly. The controller owns all
policy, provenance and result decisions; the established Legion session owns
browser authorization. No service credential is returned to a browser.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from urllib.parse import urlparse

MAX_REPLY_BYTES = 4 * 1024 * 1024
_ROUTE = re.compile(r"(?:workspace|runs/[A-Za-z0-9_.-]{1,128}(?:/receipts/(?:0|[1-9][0-9]{0,6}))?)\Z")
_POST_ROUTE = re.compile(r"(?:campaigns|runs|runs/[A-Za-z0-9_.-]{1,128}/(?:pause|resume|cancel))\Z")


class ModelLabProxyError(Exception):
    def __init__(self, status: int, code: str, detail: str):
        super().__init__(code)
        self.status, self.code, self.detail = status, code, detail

    def payload(self) -> dict:
        return {"error": self.code, "detail": self.detail, "status": "UNAVAILABLE"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def proxy_request(route: str, *, method: str = "GET", payload: dict | None = None) -> tuple[int, dict]:
    """Call only approved controller routes; fail closed if trust is incomplete."""
    matcher = _ROUTE if method == "GET" else _POST_ROUTE if method == "POST" else None
    if matcher is None or not matcher.fullmatch(route):
        raise ModelLabProxyError(404, "unknown_model_lab_route", "Unknown Model Lab endpoint.")
    base = os.environ.get("MODEL_LAB_URL", "http://127.0.0.1:8798").rstrip("/")
    parsed = urlparse(base)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1", "localhost"} or parsed.username or parsed.password or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ModelLabProxyError(503, "model_lab_trust_unconfigured", "The Model Lab bridge must target a configured loopback controller.")
    token = os.environ.get("MODEL_LAB_TOKEN", "")
    if not token:
        raise ModelLabProxyError(503, "model_lab_not_configured", "The controller bridge credential is not configured. Configure MODEL_LAB_TOKEN on both services.")
    request = urllib.request.Request(
        base + "/" + route,
        data=json.dumps(payload).encode("utf-8") if method == "POST" else None,
        method=method,
        headers={"Authorization": "Bearer " + token, "Accept": "application/json", "Content-Type": "application/json"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        try:
            response = opener.open(request, timeout=8)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            status = response.code
            raw = response.read(MAX_REPLY_BYTES + 1)
        if len(raw) > MAX_REPLY_BYTES:
            raise ValueError("reply_too_large")
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ValueError("json_object_required")
        if 300 <= status < 400:
            raise ValueError("controller_redirect_refused")
        # Protected evaluation outputs must remain sealed even if a controller
        # response accidentally includes a receipt collection.
        run = result.get("run", {})
        report = result.get("report", {})
        sealed = isinstance(run, dict) and str(run.get("use_class", run.get("split", ""))).lower() in {"promotion", "confirmation"}
        sealed = sealed or result.get("sealed") is True or result.get("protected") is True or str(result.get("use_class", "")).lower() in {"promotion", "confirmation"}
        sealed = sealed or (isinstance(report, dict) and isinstance(report.get("gates"), dict) and report["gates"].get("protected") is True)
        sealed = sealed or (isinstance(result.get("receipt_page"), dict) and result["receipt_page"].get("sealed") is True)
        if sealed and "/receipts/" in route:
            return status, {"receipts": [], "total": result.get("total", 0), "page": result.get("page", 0),
                            "page_size": result.get("page_size", 0), "has_more": False, "sealed": True}
        if sealed:
            aggregate = {key: report[key] for key in ("counts", "paired", "costs", "recommendation", "gates") if isinstance(report, dict) and key in report}
            result = {"run": {key: run[key] for key in ("id", "campaign_id", "checkpoint_id", "state", "status", "use_class", "split") if isinstance(run, dict) and key in run},
                      "report": {**aggregate, "status": "SEALED", "detail": "Protected evaluation details are sealed."}, "receipts": []}
        return status, result
    except (OSError, ValueError, urllib.error.URLError):
        raise ModelLabProxyError(503, "model_lab_unavailable", "The Model Lab controller is unavailable or returned an invalid response. No evaluation status was inferred.") from None


def same_origin_mutation(headers) -> bool:
    """JSON browser mutations require a same-origin request, without proxy trust."""
    if str(headers.get("Sec-Fetch-Site", "")).lower() in {"cross-site", "same-site"}:
        return False
    if str(headers.get("Content-Type", "")).split(";", 1)[0].strip().lower() != "application/json":
        return False
    origin = headers.get("Origin")
    if origin:
        parsed = urlparse(origin)
        if parsed.scheme not in {"http", "https"} or parsed.netloc.lower() != str(headers.get("Host", "")).lower():
            return False
    return True


def page_body() -> str:
    return r'''<style>
.model-lab { --ml-border:var(--aurora-border); --ml-soft:var(--aurora-surface); max-width:1600px; margin:auto; }
.model-lab * { box-sizing:border-box; }
.ml-eyebrow { font-size:.72rem; letter-spacing:.14em; text-transform:uppercase; color:var(--aurora-muted); margin:0 0 .55rem; }
.ml-head { display:flex; justify-content:space-between; gap:20px; flex-wrap:wrap; align-items:center; margin:10px 0 22px; }
.ml-head h1 { margin:0 0 8px; font-size:clamp(1.7rem,3vw,2.4rem); letter-spacing:-.04em; }
.ml-head p { max-width:850px; margin:0; color:var(--aurora-muted); line-height:1.6; }
.ml-toolbar { display:flex; gap:10px; align-items:center; flex-wrap:wrap; }
.ml-panel { padding:22px; border:1px solid var(--ml-border); border-radius:16px; background:var(--ml-soft); margin-bottom:18px; }
.ml-panel h2 { font-size:1.05rem; margin:0 0 14px; }
.ml-panel h3 { font-size:.92rem; margin:18px 0 10px; }
.ml-panel p { color:var(--aurora-muted); line-height:1.55; }
.ml-banner { border-left:3px solid #e5b974; background:rgba(229,185,116,.07); padding:12px 16px; border-radius:8px; margin-bottom:18px; color:#e8c991; }
.ml-banner[hidden], .model-lab [hidden] { display:none !important; }
.ml-state { font:600 .72rem ui-monospace,monospace; border:1px solid var(--ml-border); border-radius:20px; padding:6px 10px; white-space:nowrap; color:var(--aurora-secondary); }
.ml-state[data-state="healthy"], .ml-state[data-state="NATIVE_PASS"], .ml-state[data-state="COMPLETED"] { color:#8ad7bd; background:rgba(67,166,134,.1); }
.ml-grid { display:grid; grid-template-columns:minmax(280px,.85fr) minmax(400px,1.7fr); gap:18px; align-items:start; }
.ml-stats { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px; margin-bottom:18px; }
.ml-stat { padding:18px; border:1px solid var(--ml-border); border-radius:12px; background:var(--aurora-elevated); }
.ml-stat strong { font-size:1.7rem; display:block; font-weight:550; margin:6px 0; }
.ml-stat span, .ml-hint { overflow-wrap:anywhere; font-size:.78rem; color:var(--aurora-muted); }
.ml-field { display:flex; flex-direction:column; gap:6px; margin:12px 0; font-size:.8rem; color:var(--aurora-secondary); }
.ml-field input, .ml-field select, .ml-field textarea { padding:10px 12px; border:1px solid var(--ml-border); background:var(--aurora-input); color:var(--aurora-text); border-radius:8px; min-width:0; font:inherit; }
.ml-field textarea { resize:vertical; min-height:90px; }
.model-lab button { cursor:pointer; border:1px solid var(--ml-border); border-radius:8px; padding:9px 13px; background:var(--aurora-action-secondary); color:var(--aurora-text); font:inherit; font-size:.8rem; }
.model-lab button:disabled { opacity:.5; cursor:wait; }
.model-lab button:hover { border-color:var(--aurora-cyan); }
.model-lab button:focus-visible, .model-lab input:focus-visible, .model-lab select:focus-visible, .model-lab textarea:focus-visible, .model-lab summary:focus-visible { outline:2px solid var(--aurora-focus); outline-offset:3px; }
.ml-list { display:flex; flex-direction:column; gap:8px; }
.ml-list button { text-align:left; padding:14px; display:flex; justify-content:space-between; gap:12px; align-items:center; width:100%; }
.ml-list button[aria-pressed="true"] { border-color:var(--aurora-cyan); background:var(--aurora-selection); }
.ml-list strong, .ml-list small { display:block; }
.ml-list small { font-size:.72rem; margin-top:5px; color:var(--aurora-muted); }
.ml-table-wrap { overflow:auto; }
.ml-coverage-table { max-height:420px; border:1px solid var(--ml-border); border-radius:8px; }
.ml-coverage-table thead { position:sticky; top:0; background:var(--aurora-elevated); }
.ml-table { width:100%; border-collapse:collapse; font-size:.78rem; text-align:left; }
.ml-table th { color:var(--aurora-secondary); font-weight:500; padding:9px; white-space:nowrap; border-bottom:1px solid var(--ml-border); }
.ml-table td { padding:10px 9px; border-bottom:1px solid var(--ml-border); vertical-align:top; }
.ml-table [data-grade="weak"] { color:#f3b1a9; background:rgba(196,88,81,.1); }
.ml-table [data-grade="strong"] { color:#8ad7bd; background:rgba(67,166,134,.1); }
.ml-table [data-grade="unknown"] { color:var(--aurora-muted); }
.ml-details summary { cursor:pointer; padding:10px 0; color:var(--aurora-secondary); font-size:.8rem; }
.ml-json { overflow:auto; max-height:400px; background:var(--aurora-code); padding:14px; border-radius:8px; font:.72rem/1.65 ui-monospace,monospace; color:var(--aurora-secondary); white-space:pre-wrap; overflow-wrap:anywhere; }
.ml-empty { padding:16px 0; font-size:.83rem; color:var(--aurora-muted); }
.ml-receipt { border-top:1px solid var(--ml-border); padding:10px 0; }
.ml-decision { padding:16px; border-radius:10px; background:var(--aurora-elevated); margin-bottom:16px; }
.ml-decision strong { font-size:1rem; }
.ml-live { font-size:.72rem; color:var(--aurora-muted); }
@media(max-width:1000px) { .ml-grid {grid-template-columns:1fr;} }
@media(max-width:600px) { .ml-stats {grid-template-columns:repeat(2,minmax(0,1fr));} .ml-panel {padding:16px;} }
</style>
<section class="model-lab" aria-labelledby="ml-title">
  <header class="ml-head"><div><p class="ml-eyebrow">Administration / Development</p><h1 id="ml-title">SPL QLoRA Model Lab</h1><p>Compare frozen checkpoints against qualified SPL scenarios. Native Splunk evidence, paired uncertainty, and training guidance stay distinct from fast screening.</p></div><div class="ml-toolbar"><span id="ml-health" class="ml-state">CHECKING</span><button type="button" id="ml-refresh">Refresh evidence</button></div></header>
  <div id="ml-error" role="alert" class="ml-banner" hidden></div>
  <p class="ml-live" id="ml-updated" aria-live="polite">Connecting to the experiment controller…</p>
  <div class="ml-stats" aria-label="Controller inventory"><div class="ml-stat"><span>Campaigns</span><strong id="ml-campaign-count">—</strong><span>Frozen comparison conditions</span></div><div class="ml-stat"><span>Checkpoints</span><strong id="ml-checkpoint-count">—</strong><span>Registered immutable identities</span></div><div class="ml-stat"><span>Evaluation runs</span><strong id="ml-run-count">—</strong><span>Durable experiment ledger</span></div><div class="ml-stat"><span>Active runs</span><strong id="ml-active-count">—</strong><span>Confirmed by controller leases</span></div></div>
  <div class="ml-grid"><aside>
    <section class="ml-panel"><h2>Campaigns</h2><div id="ml-campaigns" class="ml-list"></div>
      <details class="ml-details"><summary>Create a campaign</summary><form id="ml-create-campaign"><label class="ml-field">Campaign ID<input name="id" required pattern="[A-Za-z0-9_.-]{1,128}" autocomplete="off"></label><label class="ml-field">Name<input name="name" required maxlength="160"></label><label class="ml-field">Baseline checkpoint<select name="baseline_id" id="ml-baseline" required></select></label><label class="ml-field">Frozen benchmark ID<input name="benchmark_id" required maxlength="128"></label><button type="submit">Create campaign</button><p class="ml-hint">Register checkpoints and trusted qualified cases through the controller before creating a run.</p></form></details>
    </section>
    <section class="ml-panel"><h2>Evaluation runs</h2><div id="ml-runs" class="ml-list"></div>
      <details class="ml-details"><summary>Queue a checkpoint evaluation</summary><form id="ml-create-run"><label class="ml-field">Run ID<input name="id" required pattern="[A-Za-z0-9_.-]{1,128}" autocomplete="off"></label><label class="ml-field">Campaign<select name="campaign_id" id="ml-run-campaign" required></select></label><label class="ml-field">Checkpoint<select name="checkpoint_id" id="ml-candidate" required></select></label><label class="ml-field">Qualified case IDs<textarea name="case_ids" required placeholder="One registered case ID per line"></textarea></label><div id="ml-known-cases"></div><button type="submit">Queue evaluation</button><p class="ml-hint">The controller enforces frozen conditions, fixture validity and split authorization. Queuing a run does not launch training.</p></form></details>
    </section>
  </aside><div>
    <section class="ml-panel"><h2>Checkpoint provenance</h2><div id="ml-checkpoints"></div></section>
    <section class="ml-panel" id="ml-detail"><h2>Run evidence</h2><p class="ml-empty">Select an evaluation run to inspect its native results, coverage and training recommendation.</p></section>
    <section class="ml-panel"><h2>Runner health and compute</h2><div id="ml-health-detail"></div><p class="ml-hint">GPU execution stays on registered external workers. Missing telemetry is unknown. Evidence classes: NATIVE_PASS / NATIVE_FAIL / SCREENED_ONLY / UNTESTED. Fast screens never count as native passes. Training guidance requires representative coverage and at least 100 comparable native pairs.</p></section>
  </div></div>
</section>
<script>
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  let workspace = null, selectedRun = null, refreshing = false, receiptView = null;
  const node = (tag, text, cls) => { const item = document.createElement(tag); if (text !== undefined && text !== null) item.textContent = String(text); if (cls) item.className = cls; return item; };
  const rows = value => Array.isArray(value) ? value : [];
  const status = item => String(item.state || item.status || 'UNKNOWN');
  const identifier = item => String(item.id || item.checkpoint_id || item.run_id || 'Unknown');
  const badge = value => { const item = node('span', value, 'ml-state'); item.dataset.state = value; return item; };
  const error = message => { $('ml-error').textContent = message || ''; $('ml-error').hidden = !message; };
  const pretty = value => node('pre', JSON.stringify(value, null, 2), 'ml-json');
  const details = (title, value) => { const item = node('details', null, 'ml-details'); item.append(node('summary', title), pretty(value)); return item; };
  const empty = message => node('p', message, 'ml-empty');
  const pct = value => typeof value === 'number' ? (value * 100).toFixed(1) + '%' : 'Unknown';
  function table(headers, data) { const wrap = node('div', null, 'ml-table-wrap'), t = node('table', null, 'ml-table'), head = node('thead'), body = node('tbody'), hr = node('tr'); headers.forEach(value => hr.append(node('th', value))); head.append(hr); data.forEach(values => { const row = node('tr'); values.forEach(value => { const td = node('td'); if (value instanceof Node) td.append(value); else td.textContent = value === undefined || value === null ? 'Unknown' : String(value); row.append(td); }); body.append(row); }); t.append(head, body); wrap.append(t); return wrap; }
  async function request(path, payload) {
    const response = await fetch('/api/model-lab/' + path, {method:payload === undefined ? 'GET' : 'POST', credentials:'same-origin', cache:'no-store', headers:payload === undefined ? {} : {'Content-Type':'application/json'}, body:payload === undefined ? undefined : JSON.stringify(payload)});
    let result; try { result = await response.json(); } catch (_) { throw new Error('The controller response could not be read.'); }
    if (!response.ok) throw new Error(result.detail || result.error || 'The controller request failed.');
    return result;
  }
  function fillSelect(id, items) { const select = $(id), old = select.value; select.replaceChildren(); const placeholder = node('option', 'Select a registered identity'); placeholder.value = ''; select.append(placeholder); items.forEach(item => { const option = node('option', item.name || identifier(item)); option.value = identifier(item); select.append(option); }); select.value = old; }
  function showWorkspace(data) {
    workspace = data;
    const campaigns = rows(data.campaigns), checkpoints = rows(data.checkpoints), runs = rows(data.runs), health = data.health || {};
    $('ml-campaign-count').textContent = campaigns.length; $('ml-checkpoint-count').textContent = checkpoints.length; $('ml-run-count').textContent = runs.length;
    $('ml-active-count').textContent = runs.filter(run => status(run).toUpperCase() === 'RUNNING').length;
    const healthState = String(health.status || health.state || 'UNKNOWN'); $('ml-health').textContent = healthState; $('ml-health').dataset.state = healthState;
    $('ml-updated').textContent = 'Last controller response: ' + new Date().toLocaleTimeString() + '. Refreshes every 15 seconds while visible.';
    const campaignList = $('ml-campaigns'); campaignList.replaceChildren();
    campaigns.forEach(campaign => { const item = node('div', null, 'ml-receipt'); item.append(node('strong', campaign.name || identifier(campaign)), node('p', 'Baseline: ' + (campaign.baseline_id || 'Unknown') + ' · Benchmark: ' + (campaign.benchmark_id || 'Unknown'), 'ml-hint')); campaignList.append(item); });
    if (!campaigns.length) campaignList.append(empty('No campaigns registered.'));
    const runList = $('ml-runs'); runList.replaceChildren();
    runs.forEach(run => { const button = node('button'); button.type = 'button'; button.setAttribute('aria-pressed', String(identifier(run) === selectedRun)); const label = node('span'); label.append(node('strong', identifier(run)), node('small', (run.checkpoint_id || 'Unknown checkpoint') + ' · ' + (run.campaign_id || 'Unknown campaign'))); button.append(label, badge(status(run))); button.addEventListener('click', () => selectRun(identifier(run))); runList.append(button); });
    if (!runs.length) runList.append(empty('No evaluation runs recorded.'));
    fillSelect('ml-baseline', checkpoints); fillSelect('ml-candidate', checkpoints); fillSelect('ml-run-campaign', campaigns);
    $('ml-known-cases').replaceChildren(details('Registered development case IDs (' + rows(data.case_ids).length + ')', rows(data.case_ids)));
    $('ml-checkpoints').replaceChildren(checkpoints.length ? table(['Checkpoint / step', 'Base revision', 'Adapter digest', 'Inference / resources'], checkpoints.map(cp => [identifier(cp) + ' / ' + (cp.step ?? cp.training_step ?? 'Unknown'), cp.base_revision || cp.base_model_revision || cp.base_model?.revision, cp.adapter_sha256 || cp.adapter_digest || 'Base weights', details('Inspect frozen recipe', cp)])) : empty('No checkpoints registered. Worker manifests must confirm completed adapter integrity.'));
    $('ml-health-detail').replaceChildren(details('Inspect controller and worker telemetry', health));
  }
  function slicesTable(title, slices) {
    const section = node('div'); section.append(node('h3', title));
    const entries = Array.isArray(slices) ? slices.map((value, i) => [value.name || value.label || String(i), value]) : Object.entries(slices || {});
    if (!entries.length) { section.append(empty('UNTESTED — no qualified evidence in this slice.')); return section; }
    const body = entries.map(([name, value]) => { if (typeof value !== 'object' || value === null) return [name, value, 'Unknown', 'Unknown', 'Unknown', 'Unknown'];
      const grade = node('span', value.evidence_class || value.coverage || value.status || (value.pairs ? 'NATIVE_EVALUATED' : 'UNVERIFIED'));
      const nativeFailures = value.native_fail ?? (value.pairs != null ? value.pairs - (value.candidate_pass || 0) : 0);
      grade.dataset.grade = nativeFailures > 0 ? 'weak' : (value.native_pass || value.candidate_pass) > 0 ? 'strong' : 'unknown';
      return [name, grade, value.pairs ?? value.attempted ?? 'Unknown', value.native_pass ?? value.passed ?? value.candidate_pass ?? 'Unknown', value.native_fail ?? value.failed ?? value.candidate_fail ?? (value.pairs != null && value.candidate_pass != null ? value.pairs - value.candidate_pass : 'Unknown'), value.inconclusive ?? 'Unknown']; });
    const heatmap = table(['Family', 'Evidence class', 'Pairs / attempts', 'Native pass', 'Native fail', 'Inconclusive'], body); heatmap.classList.add('ml-coverage-table'); heatmap.setAttribute('tabindex','0'); heatmap.setAttribute('role','region'); heatmap.setAttribute('aria-label', title); section.append(heatmap); return section;
  }
  function showRun(data) {
    const run = data.run || {}, report = data.report || {}, receipts = rows(data.receipts), container = $('ml-detail'); container.replaceChildren();
    const heading = node('div', null, 'ml-toolbar'); heading.append(node('h2', 'Run ' + identifier(run)), badge(status(run))); container.append(heading);
    const actions = node('div', null, 'ml-toolbar'); ['pause','resume','cancel'].forEach(action => { const button = node('button', action[0].toUpperCase() + action.slice(1) + ' run'); button.type = 'button'; const runState = status(run).toUpperCase(); button.disabled = ['COMPLETED','CANCELLED','FAILED'].includes(runState) || (action === 'resume' && !['PAUSED','BLOCKED'].includes(runState)) || (action === 'pause' && !['QUEUED','RUNNING','RECOVERY_REQUIRED'].includes(runState)); button.addEventListener('click', async () => { button.disabled = true; try { await request('runs/' + encodeURIComponent(identifier(run)) + '/' + action, {}); await refresh(); } catch (e) { error(e.message); } finally {button.disabled = false;} }); actions.append(button); }); container.append(actions);
    const decision = report.recommendation || report.decision || {}, advice = typeof decision === 'string' ? decision : decision.action || decision.decision || 'INSUFFICIENT_EVIDENCE';
    const decisionCard = node('div', null, 'ml-decision'); decisionCard.append(node('p', 'Training recommendation', 'ml-eyebrow'), node('strong', advice));
    rows(decision.reasons || report.reasons).forEach(reason => decisionCard.append(node('p', typeof reason === 'string' ? reason : JSON.stringify(reason)))); container.append(node('br'), decisionCard);
    const comparison = report.baseline_comparison || report.comparison || report.paired || {};
    container.append(node('h3', 'Paired native comparison'), table(['Comparable pairs', 'Base accuracy', 'Checkpoint accuracy', 'Delta / 95% interval'], [[report.counts?.comparable_native_pairs ?? comparison.n ?? comparison.comparable_pairs ?? comparison.paired_count ?? 'Unknown', pct(comparison.baseline_accuracy), pct(comparison.candidate_accuracy), comparison.delta == null ? 'Unknown' : pct(comparison.delta) + ' / [' + rows(comparison.ci95).map(pct).join(', ') + ']']]));
    container.append(details('Inspect paired statistics', comparison));
    container.append(node('p', 'Failed, blocked and inconclusive cases retain their own denominators. Small suites validate plumbing and cannot select a champion.', 'ml-hint'));
    const protectedRun = ['promotion','confirmation'].includes(String(run.use_class || run.split || '').toLowerCase()) || report.status === 'SEALED';
    if (protectedRun) { receiptView = null; container.append(empty('SEALED — protected evaluation answers and per-case patterns are unavailable in training diagnostics.')); }
    else {
      const slices = report.slices || report.diagnostics || {};
      container.append(slicesTable('SPL operation coverage', report.coverage || report.operations || slices.operations || slices.operation), slicesTable('Environment coverage', report.environments || slices.environments || slices.environment), slicesTable('Source coverage', report.sources || slices.sources || slices.source));
      container.append(details('Denominators, screening and inconclusive counts', report.counts || {}), details('GPU / native search costs', report.costs || {}));
      container.append(node('h3', 'Immutable evidence receipts'));
      const runId = identifier(run), initialPage = data.receipt_page || {page:0, total:receipts.length, page_size:receipts.length, has_more:false};
      const firstPageKey = JSON.stringify(receipts);
      if (!receiptView || receiptView.runId !== runId || receiptView.firstPageKey !== firstPageKey || receiptView.page.total !== initialPage.total) receiptView = {runId, firstPageKey, receipts:[...receipts], page:{...initialPage}};
      const receiptList = node('div'), receiptCount = node('p', null, 'ml-hint'), nextPage = node('button', 'Load next receipt page');
      receiptList.id = 'ml-receipt-list'; receiptCount.id = 'ml-receipt-count'; receiptCount.setAttribute('aria-live','polite'); nextPage.id = 'ml-next-receipts'; nextPage.type = 'button';
      const appendReceipt = receipt => { const item = node('details', null, 'ml-receipt ml-details'), title = node('summary'); title.append(node('span', String(receipt.case_id || receipt.id || 'Case') + ' · '), badge((['simulation','mock'].includes(receipt.evidence_source) ? 'SIMULATION_ONLY · ' : '') + String(receipt.verdict || receipt.evidence_class || receipt.outcome || receipt.status || 'UNKNOWN'))); item.append(title, pretty(receipt)); receiptList.append(item); };
      const updateReceiptCount = () => { receiptCount.textContent = 'Showing ' + receiptView.receipts.length + ' of ' + receiptView.page.total + ' completion receipts. Result previews are bounded; full immutable evidence remains in the controller ledger, identified by its result hash and row count.'; nextPage.hidden = receiptView.page.has_more !== true; };
      if (!receiptView.receipts.length) receiptList.append(empty('No completion receipts available. A run without receipts is not native evaluation evidence.'));
      receiptView.receipts.forEach(appendReceipt); updateReceiptCount();
      nextPage.addEventListener('click', async () => {
        nextPage.disabled = true;
        try {
          const view = receiptView, requestedPage = Number(view.page.page || 0) + 1;
          const result = await request('runs/' + encodeURIComponent(runId) + '/receipts/' + requestedPage);
          if (selectedRun !== runId || receiptView !== view) return;
          if (result.sealed === true || result.protected === true || ['promotion','confirmation'].includes(String(result.use_class || '').toLowerCase())) { receiptList.replaceChildren(); receiptCount.textContent = 'SEALED — protected per-case evidence is unavailable.'; nextPage.hidden = true; receiptView = null; return; }
          if (result.page !== requestedPage || !Array.isArray(result.receipts)) throw new Error('The controller returned an invalid receipt page.');
          result.receipts.forEach(appendReceipt); receiptView.receipts.push(...result.receipts); receiptView.page = {...result}; delete receiptView.page.receipts; updateReceiptCount(); error('');
        } catch (e) {error(e.message);} finally {nextPage.disabled = false;}
      });
      container.append(receiptCount, receiptList, nextPage);
      container.append(details('Full report and explicit coverage gaps', report));
    }
    container.append(details('Run lifecycle / frozen conditions', run));
  }
  async function selectRun(id) { selectedRun = id; if (workspace) showWorkspace(workspace); try { showRun(await request('runs/' + encodeURIComponent(id))); error(''); } catch (e) { error(e.message); } }
  async function refresh() { if (refreshing) return; refreshing = true; $('ml-refresh').disabled = true; try { const data = await request('workspace'); showWorkspace(data); error(''); if (selectedRun) showRun(await request('runs/' + encodeURIComponent(selectedRun))); } catch (e) { error(e.message); $('ml-health').textContent = 'UNAVAILABLE'; $('ml-health').dataset.state = 'UNAVAILABLE'; $('ml-updated').textContent = 'Controller unavailable. Displayed evidence, if any, is stale; current runner liveness is unknown.'; } finally { refreshing = false; $('ml-refresh').disabled = false; } }
  function form(id, route, build) { $(id).addEventListener('submit', async event => { event.preventDefault(); const button = event.currentTarget.querySelector('button[type="submit"]'); button.disabled = true; try { await request(route, build(new FormData(event.currentTarget))); event.target.reset(); await refresh(); error(''); } catch(e) {error(e.message);} finally {button.disabled = false;} }); }
  form('ml-create-campaign', 'campaigns', data => Object.fromEntries(data));
  form('ml-create-run', 'runs', data => ({...Object.fromEntries(data), case_ids:String(data.get('case_ids')).split(/[\n,]+/).map(value => value.trim()).filter(Boolean)}));
  $('ml-refresh').addEventListener('click', refresh); refresh(); setInterval(() => {if (!document.hidden) refresh();}, 15000);
})();
</script>'''
