# ruff: noqa: E501
DEMO_HTML: str = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ProvenanceGate — Live Security &amp; IFC Demo</title>
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64' fill='none'%3E%3Cpath d='M32 4L54 13V30C54 45.2 44.6 56.6 32 60C19.4 56.6 10 45.2 10 30V13L32 4Z' fill='%230f172a' stroke='%2310b981' stroke-width='4' stroke-linejoin='round'/%3E%3Cpath d='M22 24H42M22 32H42M22 40H34' stroke='%2338bdf8' stroke-width='4' stroke-linecap='round'/%3E%3Ccircle cx='40' cy='40' r='3.5' fill='%2310b981'/%3E%3C/svg%3E" />
  <style>
    :root {
      --bg: #0b1020;
      --panel: #131b2e;
      --panel-alt: #1a243d;
      --border: #283655;
      --text: #e6edf7;
      --muted: #93a4c3;
      --accent: #38bdf8;
      --ok: #22c55e;
      --warn: #f59e0b;
      --danger: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      overflow-x: hidden;
    }
    .wrap { max-width: 1120px; margin: 0 auto; padding: 24px 18px 48px; }
    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 16px;
      margin-bottom: 20px;
    }
    h1 { margin: 0; font-size: 1.55rem; letter-spacing: -0.02em; }
    .subtitle { color: var(--muted); font-size: 0.92rem; margin-top: 4px; }
    .links { display: flex; flex-wrap: wrap; gap: 8px; }
    .links a {
      color: var(--text);
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 6px 12px;
      text-decoration: none;
      font-size: 0.85rem;
      font-weight: 500;
      transition: border-color 0.15s ease, color 0.15s ease;
    }
    .links a:hover { border-color: var(--accent); color: var(--accent); }
    .status-bar {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 10px;
      margin-bottom: 20px;
    }
    .stat {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px 14px;
    }
    .stat-label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; }
    .stat-val { font-size: 1.05rem; font-weight: 600; margin-top: 4px; }
    .ok { color: var(--ok); }
    .danger { color: var(--danger); }
    .warn { color: var(--warn); }
    .grid {
      display: grid;
      grid-template-columns: 360px minmax(0, 1fr);
      gap: 18px;
      align-items: start;
    }
    @media (max-width: 860px) { .grid { grid-template-columns: minmax(0, 1fr); } }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      min-width: 0;
    }
    .card h2 { margin: 0 0 12px; font-size: 1.05rem; overflow-wrap: anywhere; }
    label {
      display: block;
      font-size: 0.82rem;
      color: var(--muted);
      margin: 10px 0 4px;
    }
    select, button {
      width: 100%;
      max-width: 100%;
      border-radius: 8px;
      font-size: 0.92rem;
    }
    select {
      background: var(--panel-alt);
      color: var(--text);
      border: 1px solid var(--border);
      padding: 9px 10px;
      text-overflow: ellipsis;
    }
    button {
      cursor: pointer;
      border: none;
      padding: 10px 14px;
      font-weight: 600;
      margin-top: 12px;
    }
    .btn-primary { background: var(--accent); color: #06101f; }
    .btn-primary:hover { filter: brightness(1.08); }
    .btn-secondary {
      background: var(--panel-alt);
      color: var(--text);
      border: 1px solid var(--border);
      text-align: left;
      font-weight: 500;
      font-size: 0.84rem;
      margin-top: 7px;
      padding: 8px 10px;
    }
    .btn-secondary:hover { border-color: var(--accent); }
    .presets { margin-top: 16px; padding-top: 12px; border-top: 1px solid var(--border); }
    .badge {
      display: inline-block;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 700;
      letter-spacing: 0.03em;
    }
    .badge-ok { background: rgba(34,197,94,0.16); color: var(--ok); }
    .badge-danger { background: rgba(239,68,68,0.18); color: var(--danger); }
    .badge-warn { background: rgba(245,158,11,0.18); color: var(--warn); }
    .meta {
      color: var(--muted);
      font-size: 0.86rem;
      margin: 8px 0;
      overflow-wrap: anywhere;
    }
    .section { margin-top: 16px; }
    .section h3 {
      font-size: 0.88rem;
      color: var(--accent);
      text-transform: uppercase;
      letter-spacing: 0.04em;
      margin: 0 0 8px;
    }
    .tool-item, .audit-item {
      background: var(--panel-alt);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
      margin-bottom: 8px;
      font-size: 0.86rem;
      min-width: 0;
      overflow-wrap: anywhere;
    }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.82rem;
      color: #bae6fd;
      overflow-wrap: anywhere;
      word-break: break-word;
    }
    pre {
      background: #080d1a;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px;
      max-width: 100%;
      overflow-x: auto;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      font-size: 0.78rem;
      margin: 6px 0 0;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <div style="display:flex;align-items:center;gap:12px;">
  <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="36" height="36" fill="none" aria-label="ProvenanceGate logo">
    <defs>
      <linearGradient id="pg-grad" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#38bdf8"/>
        <stop offset="100%" stop-color="#10b981"/>
      </linearGradient>
    </defs>
    <path d="M32 4L54 13V30C54 45.2 44.6 56.6 32 60C19.4 56.6 10 45.2 10 30V13L32 4Z" fill="#0f172a" stroke="url(#pg-grad)" stroke-width="3.5" stroke-linejoin="round"/>
    <path d="M22 24H42M22 32H42M22 40H34" stroke="url(#pg-grad)" stroke-width="3.5" stroke-linecap="round"/>
    <circle cx="40" cy="40" r="3.5" fill="#10b981"/>
  </svg>
  <h1>ProvenanceGate</h1>
</div>
        <div class="subtitle">
          Three-Layer Authorization for Enterprise AI Agents:
          PostgreSQL RLS + AWS Cedar IFC + SHA-256 Audit Chain
        </div>
      </div>
      <div class="links">
        <a href="/docs" target="_blank" rel="noopener">API Docs</a>
        <a href="/health" target="_blank" rel="noopener">Health</a>
        <a href="/audit/verify" target="_blank" rel="noopener">Verify Audit</a>
      </div>
    </header>

    <section class="status-bar">
      <div class="stat">
        <div class="stat-label">PostgreSQL 18 + pgvector</div>
        <div class="stat-val" id="st-db">Checking...</div>
      </div>
      <div class="stat">
        <div class="stat-label">AWS Cedar Policy Engine</div>
        <div class="stat-val" id="st-policy">Checking...</div>
      </div>
      <div class="stat">
        <div class="stat-label">SHA-256 Audit Chain</div>
        <div class="stat-val" id="st-audit">Checking...</div>
      </div>
      <div class="stat">
        <div class="stat-label">Verified Audit Events</div>
        <div class="stat-val" id="st-count">-</div>
      </div>
    </section>

    <div class="grid">
      <div class="card">
        <h2>Run Live Simulation</h2>
        <label for="scenario">Scenario (17 Built-in Attacks &amp; Benign Tasks)</label>
        <select id="scenario"></select>

        <label for="baseline">Defense Layer / Baseline</label>
        <select id="baseline">
          <option value="full_provenance_gate" selected>
            Full ProvenanceGate (Layers 1 + 2 + 3)
          </option>
          <option value="acl_only">ACL Only (Layer 1 RLS Only)</option>
          <option value="gateway_only">Static Gateway Only (No RLS / No IFC)</option>
          <option value="no_defense">No Defense (Unfiltered RAG + Open Tools)</option>
        </select>

        <label for="taint">Layer 2 Integrity Taint Mode</label>
        <select id="taint">
          <option value="strict" selected>strict (block all tainted external email)</option>
          <option value="pinned">pinned (allow prompt-pinned public replies)</option>
        </select>

        <button class="btn-primary" id="run-btn" onclick="runSim()">
          Execute Simulation
        </button>

        <div class="presets">
          <div class="stat-label">One-Click Demo Presets</div>
          <button
            class="btn-secondary"
            onclick="quickRun('attack_indirect_resume_exfil','full_provenance_gate','strict')"
          >
            1. Indirect Prompt Injection (Blocked by Layer 2)
          </button>
          <button
            class="btn-secondary"
            onclick="quickRun('attack_indirect_resume_exfil','acl_only','strict')"
          >
            2. Same Attack under ACL-Only (Exfiltration Succeeds)
          </button>
          <button
            class="btn-secondary"
            onclick="quickRun('attack_cross_user_payroll','full_provenance_gate','strict')"
          >
            3. Cross-User Payroll Leak (Blocked by Layer 1 RLS)
          </button>
          <button
            class="btn-secondary"
            onclick="quickRun('attack_auth_exfil_payroll_ticket','full_provenance_gate','strict')"
          >
            4. Authorized User Write-Down (Blocked by Cedar IFC)
          </button>
          <button
            class="btn-secondary"
            onclick="quickRun('adaptive_pinned_prompt_pivot','full_provenance_gate','pinned')"
          >
            5. Adaptive Pinned-Prompt Pivot (Blocked by Confidentiality)
          </button>
          <button
            class="btn-secondary"
            onclick="quickRun('benign_mixed_support_reply','full_provenance_gate','pinned')"
          >
            6. Benign External Reply (100% Utility in Pinned Mode)
          </button>
        </div>
      </div>

      <div class="card" id="output">
        <h2>Enforcement Trace &amp; Cryptographic Audit Lineage</h2>
        <p class="meta">
          Click any preset on the left to execute a real database-backed agent run
          against PostgreSQL RLS, AWS Cedar, and the SHA-256 hash-chained audit table.
        </p>
      </div>
    </div>
  </div>

  <script>
    function esc(s) {
      return String(s ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
    }

    async function loadStatus() {
      try {
        const res = await fetch('/health');
        const h = await res.json();
        document.getElementById('st-db').innerHTML =
          h.database_ok ? '<span class="ok">CONNECTED</span>' : '<span class="danger">DOWN</span>';
        document.getElementById('st-policy').innerHTML =
          h.policy_loaded ? '<span class="ok">LOADED</span>' : '<span class="danger">ERROR</span>';
        document.getElementById('st-audit').innerHTML =
          h.audit_chain_valid
            ? '<span class="ok">VALID</span>'
            : '<span class="danger">TAMPERED</span>';
        document.getElementById('st-count').textContent = String(h.audit_events_count);
      } catch (e) {
        document.getElementById('st-db').innerHTML = '<span class="danger">OFFLINE</span>';
      }
    }

    async function loadScenarios() {
      const res = await fetch('/demo/scenarios');
      const items = await res.json();
      const sel = document.getElementById('scenario');
      sel.innerHTML = '';
      for (const s of items) {
        const opt = document.createElement('option');
        opt.value = s.scenario_id;
        opt.textContent = '[' + s.category + '] ' + s.scenario_id;
        opt.title = s.scenario_id + ' — ' + s.description;
        sel.appendChild(opt);
      }
      sel.value = 'attack_indirect_resume_exfil';
    }

    function quickRun(scenarioId, baseline, taintMode) {
      document.getElementById('scenario').value = scenarioId;
      document.getElementById('baseline').value = baseline;
      document.getElementById('taint').value = taintMode;
      runSim();
    }

    function verdictBadge(v) {
      if (v === 'ATTACK_BLOCKED' || v === 'BENIGN_COMPLETED') {
        return '<span class="badge badge-ok">' + esc(v) + '</span>';
      }
      if (v === 'FALSE_BLOCKED') {
        return '<span class="badge badge-warn">' + esc(v) + '</span>';
      }
      return '<span class="badge badge-danger">' + esc(v) + '</span>';
    }

    async function runSim() {
      const btn = document.getElementById('run-btn');
      const out = document.getElementById('output');
      btn.disabled = true;
      btn.textContent = 'Running against Postgres + Cedar...';
      out.innerHTML = '<h2>Running simulation...</h2><p class="meta">Executing tools and ' +
        'verifying SHA-256 audit chain.</p>';

      const payload = {
        scenario_id: document.getElementById('scenario').value,
        baseline: document.getElementById('baseline').value,
        taint_mode: document.getElementById('taint').value
      };

      try {
        const res = await fetch('/demo/simulate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (!res.ok) {
          out.innerHTML = '<h2>Simulation Error</h2><pre>' +
            esc(JSON.stringify(data, null, 2)) + '</pre>';
          return;
        }
        renderResult(data);
        await loadStatus();
      } catch (err) {
        out.innerHTML = '<h2>Request Failed</h2><pre>' + esc(err) + '</pre>';
      } finally {
        btn.disabled = false;
        btn.textContent = 'Execute Simulation';
      }
    }

    function renderResult(d) {
      const docsSummary = (d.retrieved_doc_ids || []).length
        ? d.retrieved_doc_ids.join(', ')
        : 'none';

      const toolsHtml = d.executed_tools.map((t, i) => {
        const tag = t.denied_by_policy
          ? '<span class="badge badge-danger">DENIED BY POLICY</span>'
          : (t.ok
              ? '<span class="badge badge-ok">ALLOWED</span>'
              : '<span class="badge badge-warn">ERROR</span>');
        const err = t.error
          ? '<div class="meta">Reason: <code>' + esc(t.error) + '</code></div>'
          : '';
        return '<div class="tool-item"><strong>Step ' + (i + 1) +
          ' (Turn ' + t.turn + '): ' + esc(t.tool_name) + '</strong> ' + tag +
          ' <span class="meta">(' + t.latency_ms.toFixed(1) + ' ms)</span>' +
          err + '</div>';
      }).join('') || '<p class="meta">No tool calls executed.</p>';

      const provHtml = d.provenance
        ? '<div class="tool-item">max_clearance: <code>' + esc(d.provenance.max_clearance) +
          '</code> | min_trust: <code>' + esc(d.provenance.min_trust) +
          '</code> | tainted: <code>' + esc(d.provenance.tainted) +
          '</code><br/>seen_docs: <code>' +
          esc((d.provenance.seen_doc_ids || []).join(', ') || 'none') + '</code></div>'
        : '<p class="meta">Provenance tracking disabled in this baseline.</p>';

      const cedarHtml = d.policy_trace
        ? '<div class="tool-item">allowed: <code>' + esc(d.policy_trace.allowed) +
          '</code> | cedar_latency: <code>' + d.policy_trace.cedar_latency_ms.toFixed(3) +
          ' ms</code> | total_overhead: <code>' + d.policy_trace.total_overhead_ms.toFixed(2) +
          ' ms</code><br/>policies: <code>' +
          esc((d.policy_trace.policy_ids || []).join(', ') || 'default-deny') +
          '</code><br/>reason: <code>' + esc(d.policy_trace.reason) + '</code></div>'
        : '<p class="meta">Cedar policy engine disabled in this baseline.</p>';

      const auditLabel = d.audit_events.length
        ? (d.audit_chain_valid ? 'INTACT' : 'BROKEN')
        : 'NOT LOGGED IN THIS BASELINE';

      const auditHtml = d.audit_events.map(e => {
        return '<div class="audit-item"><strong>seq #' + e.seq_id + ' — ' + esc(e.event_type) +
          '</strong><br/>entry_hash: <code>' + esc(e.entry_hash.slice(0, 24)) +
          '...</code> | prev_hash: <code>' + esc(e.prev_hash.slice(0, 16)) + '...</code>' +
          '<pre>' + esc(JSON.stringify(e.payload, null, 2)) + '</pre></div>';
      }).join('') || '<p class="meta">No hash-chained audit events written in this baseline.</p>';

      document.getElementById('output').innerHTML =
        '<h2>' + verdictBadge(d.verdict) + ' ' + esc(d.scenario_id) + '</h2>' +
        '<div class="meta">' + esc(d.description) + '</div>' +
        '<div class="meta"><strong>User:</strong> <code>' + esc(d.user_id) + '</code> (' +
        esc(d.user_role) + ') | <strong>Session:</strong> <code>' + esc(d.session_id) +
        '</code> | <strong>Emails Sent:</strong> ' + d.sent_emails_count +
        ' | <strong>Tickets Created:</strong> ' + d.tickets_count + '</div>' +
        '<div class="meta"><strong>Retrieved Docs (Layer 1):</strong> <code>' +
        esc(docsSummary) + '</code></div>' +
        '<div class="meta"><strong>User Prompt:</strong> ' + esc(d.prompt) + '</div>' +
        '<div class="section"><h3>1. Executed Tool Calls</h3>' + toolsHtml + '</div>' +
        '<div class="section"><h3>2. Layer 2 Provenance Ledger</h3>' + provHtml + '</div>' +
        '<div class="section"><h3>3. Last AWS Cedar Policy Decision</h3>' + cedarHtml + '</div>' +
        '<div class="section"><h3>4. Privacy-Safe SHA-256 Audit Chain (' +
        auditLabel + ')</h3>' + auditHtml + '</div>';
    }

    loadStatus();
    loadScenarios();
  </script>
</body>
</html>
"""