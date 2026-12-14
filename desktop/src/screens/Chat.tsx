// Chat screen — one Run action per prompt, visible local/remote backend and
// evidence badges, clear streaming and cancel (spec §7). Billing is opt-in
// with a hard per-run ceiling and a signed receipt per completed run.
//
// Data: useFleet() (docs/daemon-api.md §fleet-runs). The daemon does not
// serve the fleet endpoints yet — when they 404 this screen says so honestly
// instead of faking runs (house pattern: frozen contract first).
import { useState } from "react";
import { Icon } from "../components/icons";
import { trunc } from "../components/format";
import { useFleet } from "../api/fleet";
import type { EvidenceBadgeKind, RunJob, RunState } from "../api/types";

const RUN_STATE_META: Record<RunState, { label: string; cls: string }> = {
  queued: { label: "queued", cls: "st-meta" },
  verifying: { label: "verifying", cls: "st-meta" },
  waiting_for_seed: { label: "waiting for seed", cls: "st-meta" },
  streaming: { label: "streaming", cls: "st-down" },
  complete: { label: "complete", cls: "st-done" },
  cancelled: { label: "cancelled", cls: "st-stall" },
  truncated: { label: "truncated", cls: "st-meta" },
  tool_failure: { label: "tool failure", cls: "st-stall" },
  failed: { label: "failed", cls: "st-stall" },
};

const ACTIVE_STATES: RunState[] = [
  "queued",
  "verifying",
  "waiting_for_seed",
  "streaming",
];

const BADGE_META: Record<
  EvidenceBadgeKind,
  { label: string; icon: string; color: string }
> = {
  catalog_anchored: {
    label: "catalog-anchored",
    icon: "check",
    color: "var(--ok)",
  },
  file_verified: { label: "file-verified", icon: "check", color: "var(--ok)" },
  worker_identity: { label: "worker-identity", icon: "key", color: "var(--info)" },
  replay_verified: {
    label: "replay-verified",
    icon: "pulse",
    color: "var(--accent-dim)",
  },
};

function RunCard({ run, onCancel }: { run: RunJob; onCancel: (id: string) => void }) {
  const [expanded, setExpanded] = useState(run.state === "streaming");
  const meta = RUN_STATE_META[run.state] ?? RUN_STATE_META.queued;
  const active = ACTIVE_STATES.includes(run.state);

  return (
    <div className={"run-card" + (expanded ? " expanded" : "")}>
      <div className="run-head" onClick={() => setExpanded(!expanded)}>
        <span className={"run-state-pill status-pill " + meta.cls}>
          <span className="sp-dot" />
          {meta.label}
        </span>
        <span className="run-model mono">
          {run.model}@{trunc(run.revision, 6) || "latest"}
        </span>
        <span className="run-backend dim">
          {run.backend === "local" ? "on this machine" : "on the fleet"}
        </span>
        <span className="run-meta-right">
          {run.badges.map((b) => {
            const m = BADGE_META[b.kind];
            if (!m) return null;
            return (
              <span
                key={b.kind}
                className="evidence-chip"
                title={b.detail}
                style={{ color: m.color }}
              >
                <Icon name={m.icon} size={11} stroke={2} />
                {m.label}
              </span>
            );
          })}
          {active && (
            <button
              className="icon-btn"
              title="Cancel run"
              onClick={(e) => {
                e.stopPropagation();
                onCancel(run.id);
              }}
            >
              <Icon name="close" size={13} />
            </button>
          )}
          <Icon
            name="chevron"
            size={14}
            style={{
              color: "var(--fg-faint)",
              transform: expanded ? "rotate(90deg)" : "none",
              transition: "transform .18s",
            }}
          />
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
          {run.state === "streaming" && (
            <div className="run-streaming-hint">
              <span className="sp-dot" />
              streaming…
            </div>
          )}
          {run.error && <div className="run-error dim">{run.error}</div>}
          <div className="run-footer">
            {run.receipt && (
              <span className="run-stat">
                <span className="dm-lbl">receipt</span>
                <span className="dm-val mono">
                  {run.receipt.billed} {run.receipt.currency} · cap{" "}
                  {run.receipt.cap} · {run.receipt.tokens_in}→
                  {run.receipt.tokens_out} tok · sig {trunc(run.receipt.sig, 4)}
                </span>
              </span>
            )}
            <span className="run-stat" style={{ marginLeft: "auto" }}>
              <span className="dm-lbl">job</span>
              <span className="dm-val mono dim">{trunc(run.id, 6)}</span>
            </span>
          </div>
        </div>
      )}
    </div>
  );
}

export function ChatScreen() {
  const fleet = useFleet();
  const [model, setModel] = useState("");
  const [revision, setRevision] = useState("");
  const [backend, setBackend] = useState<"local" | "remote">("local");
  const [prompt, setPrompt] = useState("");
  const [showBilling, setShowBilling] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const billing = fleet.billing;
  const activeRuns = fleet.runs.filter((r) => ACTIVE_STATES.includes(r.state));
  const restRuns = fleet.runs.filter((r) => !ACTIVE_STATES.includes(r.state));

  const handleRun = async () => {
    if (!prompt.trim() || !model.trim()) return;
    setBusy(true);
    setRunError(null);
    try {
      await fleet.startRun({
        model: model.trim(),
        revision: revision.trim() || undefined,
        prompt: prompt.trim(),
        backend,
        // Per-run ceiling comes from the billing setting (Chat → Billing);
        // the contract allows an override here when the daemon serves it.
      });
      setPrompt("");
    } catch (e) {
      setRunError(String(e));
    } finally {
      setBusy(false);
    }
  };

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
          <button
            className={"btn btn-sm" + (showBilling ? " btn-primary" : "")}
            onClick={() => setShowBilling(!showBilling)}
          >
            <Icon name="key" size={13} /> Billing
          </button>
        </div>
      </div>

      {showBilling && (
        <div
          style={{
            padding: "0 var(--content-pad)",
            borderBottom: "1px solid var(--border-soft)",
          }}
        >
          <div className={"billing-panel" + (billing?.opt_in ? " on" : "")}>
            <div className="billing-head">
              <Icon
                name="key"
                size={14}
                style={{
                  color: billing?.opt_in
                    ? "var(--accent-dim)"
                    : "var(--fg-faint)",
                }}
              />
              <span className="billing-title">Billing</span>
              <label
                className={"toggle-row" + (billing?.opt_in ? " on" : "")}
                style={{ marginLeft: "auto", padding: "5px 10px" }}
                onClick={() =>
                  fleet.supported &&
                  fleet.updateBilling({ opt_in: !(billing?.opt_in ?? false) })
                }
              >
                <span className="tr-switch">
                  <span className="tr-knob" />
                </span>
              </label>
            </div>
            {billing?.opt_in && (
              <div className="billing-body">
                <div
                  className="field"
                  style={{ flexDirection: "row", alignItems: "center", gap: 10 }}
                >
                  <span
                    className="field-label"
                    style={{ whiteSpace: "nowrap" }}
                  >
                    max per run
                  </span>
                  <input
                    className="text-input"
                    style={{ width: 120 }}
                    type="number"
                    step="0.00000001"
                    defaultValue={billing.max_per_run}
                    onBlur={(e) =>
                      fleet.updateBilling({ max_per_run: Number(e.target.value) })
                    }
                  />
                  <span className="dim" style={{ fontSize: 12 }}>
                    {billing.currency}
                  </span>
                </div>
                <div className="field-hint" style={{ marginTop: 4 }}>
                  Runs are rejected before dispatch if the quoted price exceeds
                  this ceiling. Each completed run produces a signed receipt.
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      <div className="content">
        {!fleet.supported && (
          <div className="callout-note" style={{ marginBottom: 16 }}>
            <Icon name="shield" size={15} />
            <span>
              Daemon fleet endpoints aren't wired yet — the contract is frozen in{" "}
              <span className="mono">docs/daemon-api.md §fleet-runs</span>. The
              engine is CLI-complete meanwhile:{" "}
              <span className="mono">
                carl schedule · request-sign · run-gate · receipt-sign
              </span>
              . No account needed for catalog, local inference or seeding.
            </span>
          </div>
        )}

        {fleet.offline && (
          <div className="callout-note" style={{ marginBottom: 16 }}>
            <Icon name="shield" size={15} />
            <span>
              Daemon unreachable — runs, billing and workers come back when the
              daemon is up (its log is at{" "}
              <span className="mono">~/.config/carl/daemon.log</span>).
            </span>
          </div>
        )}

        {fleet.runs.length === 0 && fleet.supported && !fleet.offline && (
          <div className="empty">
            <div className="empty-glyph">
              <Icon name="chat" size={26} />
            </div>
            <div className="empty-title">No runs yet</div>
            <div className="empty-sub">
              Pick a model and send a prompt. Runs are scheduled to a local lane
              or a signed-offer worker; you'll see verifying → queued → streaming
              instead of a generic spinner.
            </div>
          </div>
        )}

        <div className="run-list">
          {activeRuns.map((r) => (
            <RunCard key={r.id} run={r} onCancel={(id) => fleet.cancelRun(id)} />
          ))}
          {restRuns.length > 0 && (
            <>
              <div className="run-section-sep">
                <span
                  className="dim"
                  style={{
                    fontSize: 11,
                    textTransform: "uppercase",
                    letterSpacing: "0.06em",
                  }}
                >
                  history
                </span>
                <div style={{ flex: 1, height: 1, background: "var(--border-soft)" }} />
              </div>
              {restRuns.map((r) => (
                <RunCard key={r.id} run={r} onCancel={(id) => fleet.cancelRun(id)} />
              ))}
            </>
          )}
        </div>
      </div>

      <div className="chat-composer">
        <div className="composer-row">
          <input
            className="text-input"
            style={{ width: 190, flexShrink: 0 }}
            placeholder="model (HF repo or lane id)"
            value={model}
            onChange={(e) => setModel(e.target.value)}
          />
          <input
            className="text-input"
            style={{ width: 110, flexShrink: 0 }}
            placeholder="revision"
            value={revision}
            onChange={(e) => setRevision(e.target.value)}
          />
          <div className="route-select" style={{ flexShrink: 0 }} title="Backend">
            {(["local", "remote"] as const).map((b) => (
              <button
                key={b}
                className={"rsl-btn" + (backend === b ? " active" : "")}
                onClick={() => setBackend(b)}
              >
                {b === "local" ? "this machine" : "fleet"}
              </button>
            ))}
          </div>
          <textarea
            className="text-input chat-textarea"
            placeholder="Prompt… (Enter to run, Shift+Enter for newline)"
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                void handleRun();
              }
            }}
            rows={2}
          />
          <button
            className="btn btn-primary"
            style={{ flexShrink: 0, alignSelf: "flex-end" }}
            onClick={() => void handleRun()}
            disabled={!prompt.trim() || !model.trim() || busy || !fleet.supported}
            title={fleet.supported ? undefined : "daemon fleet endpoints not wired yet"}
          >
            <Icon name="seeding" size={13} /> Run
          </button>
        </div>
        {runError && <div className="drv-err" style={{ marginTop: 8 }}>{runError}</div>}
        {billing?.opt_in && (
          <div className="composer-billing-hint">
            <Icon name="key" size={11} style={{ color: "var(--accent-dim)" }} />
            billing on · max {billing.max_per_run} {billing.currency}/run
          </div>
        )}
      </div>
    </div>
  );
}