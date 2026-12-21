"""Compact control surface inside the existing authenticated Legion shell."""

def page_body():
    return '''<link rel="stylesheet" href="/assets/legion/synthetic-data.css">
<link rel="stylesheet" href="/assets/legion/lab-orchestrator.css">
<main class="sd-page lab-page">
<header class="sd-hero"><div><p class="sd-kicker">Administration / Model Lab</p><h1>Lab control</h1><p>Choose a frozen curriculum or development scenario, dispatch supported work, and inspect retained evidence.</p></div><span class="sd-chip" id="lab-worker">Checking worker</span></header>
<nav class="lab-links" aria-label="Component authorities"><a href="/model-lab">Model Lab</a><a href="/synthetic-data">Synthetic Data</a><a href="/configure">Companion configuration</a><a href="/cases">Cases</a></nav>
<div id="lab-message" role="status" aria-live="polite"></div>
<section class="sd-card"><div class="lab-heading"><h2>Hosts and services</h2><button id="lab-preflight" type="button">Refresh live preflight</button></div><p id="lab-observed" class="sd-help"></p><div class="lab-table-scroll"><table><thead><tr><th>Host</th><th>Roles</th><th>Availability</th><th>Details</th></tr></thead><tbody id="lab-hosts"></tbody></table></div></section>
<div class="sd-columns"><section class="sd-card"><h2>Dispatch work</h2><form id="lab-form"><label>Operation<select id="lab-operation"><option value="curriculum_verify">Verify frozen curriculum and exports</option><option value="curriculum_candidates">Compare SPLJudge curriculum candidates</option><option value="curriculum_compatibility">Check worker data compatibility · no training</option><option value="worker_readiness">Inspect worker readiness · no model load</option><option value="synthetic_canary">Run bounded synthetic development canary</option><option value="native_development">Evaluate registered native development scenario</option><option value="companion_regression">Check Companion connection and persisted case</option><option value="model_probe">Run allocated model integration</option></select></label>
<label data-field="release">Frozen release<select id="lab-release"><option>curriculum-0.3.2-20261026</option></select></label>
<label data-field="worker" hidden>Worker<select id="lab-target"><option value="jupiter">Jupiter · allocation required</option><option value="granite-amd">Granite AMD · CPU checks; model blocked</option></select></label>
<label data-field="export" hidden>Validated export<select id="lab-export"><option>granite42-3b-mixed-skills-short512</option><option>granite42-3b-mixed-skills-short768</option><option>ornith15-9b-mixed-skills-short768</option></select></label>
<label data-field="environment_id" hidden>Saved development environment<select id="lab-environment"><option value="">No saved environment selected</option></select></label>
<label data-field="scenario_id" hidden>Registered development scenario<select id="lab-scenario"><option value="">No qualified scenario registered</option></select></label>
<label data-field="model" hidden>Exact configured model<input id="lab-model" autocomplete="off" placeholder="Exact model ID; no substitution"></label>
<p class="sd-help">Readiness and qualification gates remain visible. Training and protected final evaluation are unavailable here.</p><button type="submit">Queue operation</button></form></section>
<section class="sd-card"><h2>Validation allowance</h2><div id="lab-budgets"></div><p class="sd-help">Reservations count uncertain attempts. Native, model, indexed, simulated, and independently reviewed evidence retain their own scope.</p><h3>Canonical state</h3><dl id="lab-mapping"></dl></section></div>
<section class="sd-card"><h2>Jobs and recovery</h2><p class="sd-help">Jobs survive the browser closing. Cancel revokes the controller lease; ambiguous ingestion requires reconciliation. Component execution records remain authoritative.</p><div id="lab-jobs"></div></section>
<section class="sd-card"><h2>Selected evidence</h2><p id="lab-evidence-state">Select Inspect on a job.</p><pre id="lab-evidence" tabindex="0"></pre></section>
</main><script src="/assets/legion/lab-orchestrator.js" defer></script>'''
