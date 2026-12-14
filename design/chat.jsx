// chat.jsx — Chat screen: run a model, stream output, evidence badges, billing

const RUN_STATES = {
  queued:        { label: "queued",            cls: "st-meta" },
  verifying:     { label: "verifying",         cls: "st-meta" },
  waiting_seed:  { label: "waiting for seed",  cls: "st-meta" },
  streaming:     { label: "streaming",         cls: "st-down" },
  complete:      { label: "complete",          cls: "st-done" },
  cancelled:     { label: "cancelled",         cls: "st-stall" },
  failed:        { label: "failed",            cls: "st-stall" },
  truncated:     { label: "truncated",         cls: "st-meta" },
};

const EVIDENCE_BADGES = {
  catalog_anchored:  { label: "catalog-anchored",  icon: "check",   color: "var(--ok)" },
  file_verified:     { label: "file-verified",     icon: "check",   color: "var(--ok)" },
  worker_identity:   { label: "worker-identity",   icon: "key",     color: "var(--info)" },
  replay_verified:   { label: "replay-verified",   icon: "pulse",   color: "var(--accent-dim)" },
};

const MOCK_RUNS = [
  {
    id: "r1",
    model: "gpt2",
    revision: "a1b2c3d4",
    state: "complete",
    backend: "local",
    backendLabel: "TensorFold :8008",
    prompt: "Explain the difference between TCP and UDP in two sentences.",
    output: "TCP is connection-oriented and guarantees ordered, reliable delivery with flow control, while UDP is connectionless and provides best-effort, low-latency datagram delivery without ordering guarantees. TCP is suited for applications requiring reliability (web, email), while UDP is preferred for real-time applications (gaming, VoIP) where speed matters more than perfect delivery.",
    evidence: ["catalog_anchored", "file_verified", "worker_identity"],
    tokensIn: 18,
    tokensOut: 87,
    costBtc: 0.0000018,
    costUsd: 0.12,
    startedAt: "today, 13:44",
    durationMs: 4200,
  },
  {
    id: "r2",
    model: "phi-3-mini",
    revision: "e5f6a7b8",
    state: "streaming",
    backend: "remote",
    backendLabel: "worker:gfx1151-lane",
    prompt: "Write a bash script that lists the 10 largest files under /var/log.",
    output: "#!/bin/bash\n# list 10 largest files under /var/log\nfind /var/log -type f -printf '%s %p\\n' | sort -rn | head -10 | awk '{print $2 \"\\t\" $1}'",
    evidence: ["catalog_anchored", "replay_verified"],
    tokensIn: 22,
    tokensOut: 41,
    costBtc: null,
    costUsd: null,
    startedAt: "today, 14:01",
    durationMs: null,
  },
  {
    id: "r3",
    model: "smollm-135m",
    revision: "c9d0e1f2",
    state: "queued",
    backend: "remote",
    backendLabel: "worker:qwen4-prod",
    prompt: "Summarise the BitTorrent protocol in three bullet points.",
    output: null,
    evidence: [],
    tokensIn: 14,
    tokensOut: null,
    costBtc: null,
    costUsd: null,
    startedAt: "today, 14:09",
    durationMs: null,
  },
  {
    id: "r4",
    model: "deepseek-v4.1-flash",
    revision: "3a4b5c6d",
    state: "waiting_seed",
    backend: "remote",
    backendLabel: "worker:tf-lane-8009",
    prompt: "What is the SHA-256 of the empty string?",
    output: null,
    evidence: ["catalog_anchored"],
    tokensIn: 11,
    tokensOut: null,
    costBtc: null,
    costUsd: null,
    startedAt: "today, 14:12",
    durationMs: null,
  },
];

function RunCard({ run }) {
  const [expanded, setExpanded] = React.useState(run.state === "streaming");
  const stateMeta = RUN_STATES[run.state] || RUN_STATES.queued;
  const isStreaming = run.state === "streaming";
  const isTerminal = ["complete", "cancelled", "failed", "truncated"].includes(run.state);

  return (
    <div className={"run-card" + (expanded ? " expanded" : "")}>
      <div className="run-head" onClick={() => setExpanded(!expanded)}>
        <span className={"run-state-pill status-pill " + stateMeta.cls}>
          <span className="sp-dot" />
          {stateMeta.label}
        </span>
        <span className="run-model mono">{run.model}@{run.revision}</span>
        <span className="run-backend dim">{run.backendLabel}</span>
        <span className="run-meta-right">
          {run.evidence.map((k) => {
            const b = EVIDENCE_BADGES[k];
            if (!b) return null;
            return (
              <span key={k} className="evidence-chip" title={b.label} style={{ color: b.color }}>
                <Icon name={b.icon} size={11} stroke={2} />
                {b.label}
              </span>
            );
          })}
          <Icon name="chevron" size={14} style={{ color: "var(--fg-faint)", transform: expanded ? "rotate(90deg)" : "none", transition: "transform .18s" }} />
        </span>
      </div>
      {expanded && (
        <div className="run-body">
          <div className="run-prompt">
            <span className="run-field-lbl">prompt</span>
            <div className="run-prompt-txt">{run.prompt}</div>
          </div>
          {run.output && (
            <div className="run-output">
              <span className="run-field-lbl">output</span>
              <pre className="run-output-txt mono">{run.output}</pre>
            </div>
          )}
          {isStreaming && (
            <div className="run-streaming-hint">
              <span className="sp-dot" style={{ background: "var(--accent-dim)" }} />
              streaming…
            </div>
          )}
          <div className="run-footer">
            <span className="run-stat">
              <span className="dm-lbl">tokens</span>
              <span className="dm-val mono">{run.tokensIn}→{run.tokensOut ?? "…"}</span>
            </span>
            {run.costBtc != null && (
              <span className="run-stat">
                <span className="dm-lbl">cost</span>
                <span className="dm-val mono">{run.costBtc.toFixed(8)} BTC · ${run.costUsd.toFixed(2)}</span>
              </span>
            )}
            {run.durationMs != null && (
              <span className="run-stat">
                <span className="dm-lbl">latency</span>
                <span className="dm-val mono">{(run.durationMs / 1000).toFixed(1)}s</span>
              </span>
            )}
            <span className="run-stat dim" style={{ marginLeft: "auto" }}>{run.startedAt}</span>
          </div>
        </div>
      )}
    </div>
  );
}

function BillingPanel({ onToggle, billingOn, maxBtc, setMaxBtc }) {
  return (
    <div className={"billing-panel" + (billingOn ? " on" : "")}>
      <div className="billing-head">
        <Icon name="key" size={14} style={{ color: billingOn ? "var(--accent-dim)" : "var(--fg-faint)" }} />
        <span className="billing-title">Billing</span>
        <label className={"toggle-row" + (billingOn ? " on" : "")} onClick={onToggle} style={{ marginLeft: "auto", padding: "5px 10px" }}>
          <span className="tr-switch"><span className="tr-knob" /></span>
        </label>
      </div>
      {billingOn && (
        <div className="billing-body">
          <div className="field" style={{ flexDirection: "row", alignItems: "center", gap: 10 }}>
            <span className="field-label" style={{ whiteSpace: "nowrap" }}>max per run</span>
            <input
              className="text-input"
              style={{ width: 120 }}
              type="number"
              step="0.00000001"
              value={maxBtc}
              onChange={(e) => setMaxBtc(e.target.value)}
            />
            <span className="dim" style={{ fontSize: 12 }}>BTC</span>
          </div>
          <div className="field-hint" style={{ marginTop: 4 }}>
            Runs are rejected before dispatch if the quoted price exceeds this ceiling.
            Each completed run produces a signed receipt.
          </div>
        </div>
      )}
    </div>
  );
}

function ChatScreen() {
  const [runs, setRuns] = React.useState(MOCK_RUNS);
  const [prompt, setPrompt] = React.useState("");
  const [model, setModel] = React.useState("gpt2");
  const [billingOn, setBillingOn] = React.useState(false);
  const [maxBtc, setMaxBtc] = React.useState("0.0001");
  const [showBilling, setShowBilling] = React.useState(false);

  const handleRun = () => {
    if (!prompt.trim()) return;
    const newRun = {
      id: "r" + (runs.length + 1),
      model,
      revision: "latest",
      state: "queued",
      backend: "local",
      backendLabel: "TensorFold :8008",
      prompt: prompt.trim(),
      output: null,
      evidence: [],
      tokensIn: prompt.trim().split(/\s+/).length,
      tokensOut: null,
      costBtc: null,
      costUsd: null,
      startedAt: "just now",
      durationMs: null,
    };
    setRuns([newRun, ...runs]);
    setPrompt("");
  };

  const activeRuns = runs.filter((r) => !["complete", "cancelled", "failed", "truncated"].includes(r.state));
  const completedRuns = runs.filter((r) => ["complete", "cancelled", "failed", "truncated"].includes(r.state));

  return (
    <div className="screen">
      <div className="topbar">
        <div className="topbar-l">
          <span className="screen-title">Chat</span>
          {activeRuns.length > 0 && (
            <span className="status-pill st-down">
              <span className="sp-dot" />
              {activeRuns.length} active
            </span>
          )}
        </div>
        <div className="topbar-r">
          <button className={"btn btn-sm" + (showBilling ? " btn-primary" : "")} onClick={() => setShowBilling(!showBilling)}>
            <Icon name="key" size={13} /> Billing
          </button>
        </div>
      </div>

      {showBilling && (
        <div style={{ padding: "0 var(--content-pad)", borderBottom: "1px solid var(--border-soft)" }}>
          <BillingPanel
            billingOn={billingOn}
            onToggle={() => setBillingOn(!billingOn)}
            maxBtc={maxBtc}
            setMaxBtc={setMaxBtc}
          />
        </div>
      )}

      <div className="content" style={{ display: "flex", flexDirection: "column", gap: 0 }}>
        {runs.length === 0 && (
          <div className="empty">
            <div className="empty-glyph"><Icon name="discover" size={26} /></div>
            <div className="empty-title">No runs yet</div>
            <div className="empty-sub">Pick a model and send a prompt to start a run. Runs are scheduled to local or remote workers.</div>
          </div>
        )}
        <div className="run-list">
          {activeRuns.map((r) => <RunCard key={r.id} run={r} />)}
          {completedRuns.length > 0 && (
            <>
              <div className="run-section-sep">
                <span className="dim" style={{ fontSize: 11, textTransform: "uppercase", letterSpacing: "0.06em" }}>history</span>
                <div style={{ flex: 1, height: 1, background: "var(--border-soft)" }} />
              </div>
              {completedRuns.map((r) => <RunCard key={r.id} run={r} />)}
            </>
          )}
        </div>
      </div>

      <div className="chat-composer">
        <div className="composer-row">
          <select
            className="text-input"
            style={{ width: 180, flexShrink: 0 }}
            value={model}
            onChange={(e) => setModel(e.target.value)}
          >
            <option value="gpt2">gpt2</option>
            <option value="phi-3-mini">phi-3-mini</option>
            <option value="smollm-135m">smollm-135m</option>
            <option value="deepseek-v4.1-flash">deepseek-v4.1-flash</option>
          </select>
          <textarea
            className="text-input chat-textarea"
            placeholder="Send a prompt… (Enter to run, Shift+Enter for newline)"
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); handleRun(); } }}
            rows={2}
          />
          <button
            className="btn btn-primary"
            style={{ flexShrink: 0, alignSelf: "flex-end" }}
            onClick={handleRun}
            disabled={!prompt.trim()}
          >
            <Icon name="seeding" size={13} /> Run
          </button>
        </div>
        {billingOn && (
          <div className="composer-billing-hint">
            <Icon name="key" size={11} style={{ color: "var(--accent-dim)" }} />
            billing on · max {maxBtc} BTC/run
          </div>
        )}
      </div>
    </div>
  );
}

Object.assign(window, { ChatScreen, RUN_STATES, EVIDENCE_BADGES, MOCK_RUNS });