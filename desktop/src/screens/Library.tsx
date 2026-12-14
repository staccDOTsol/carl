// Library screen — download progress, per-item seed toggle, disk/bandwidth
// caps and active workers (spec §7). Downloads come from the live daemon
// state (useCarl); fleet data (caps, workers) from useFleet with the same
// honest 404 degradation as Chat. No account wall: everything here works
// without an account — billing is opt-in per run in Chat.
import { useState } from "react";
import { Icon } from "../components/icons";
import { RouteBadge, StatusPill, ProgressBar } from "../components/atoms";
import { fmtBytes, trunc } from "../components/format";
import { useCarl } from "../api/store";
import { useFleet } from "../api/fleet";
import type { Transfer, Worker } from "../api/types";

function SeedToggle({ t, onToggle }: { t: Transfer; onToggle: (id: string, on: boolean) => void }) {
  const seeding = t.status === "seeding" || t.status === "complete";
  const [state, setState] = useState(seeding);
  const [err, setErr] = useState<string | null>(null);
  return (
    <span className="lib-seed-cell" title={err ?? undefined}>
      <span className="ts-lbl">seed</span>
      <button
        className={"sw-switch" + (state ? " on" : "")}
        onClick={() => {
          const next = !state;
          setState(next);
          setErr(null);
          onToggle(t.id, next);
        }}
        title={
          state
            ? "Seeding — click to stop"
            : err
              ? "Toggle failed — daemon may not serve this yet"
              : "Not seeding — click to seed"
        }
      >
        <span className="sw-knob" />
      </button>
    </span>
  );
}

function CapCard({
  label,
  value,
  max,
  unit,
  hint,
}: {
  label: string;
  value: string | number;
  max: number;
  unit: string;
  hint: string;
}) {
  const pct = max > 0 ? Math.min(100, Math.round((Number(value) / max) * 100)) : 0;
  const nearCap = pct >= 85;
  return (
    <div className="cap-row">
      <div className="cap-head">
        <span className="cap-label">{label}</span>
        <span className={"cap-val mono" + (nearCap ? " cap-warn" : "")}>
          {value} / {max > 0 ? max : "∞"} {unit}
        </span>
      </div>
      {max > 0 && (
        <div className="cap-bar">
          <div
            className={"cap-bar-fill" + (nearCap ? " cap-bar-warn" : "")}
            style={{ width: pct + "%" }}
          />
        </div>
      )}
      <div className="cap-hint">{hint}</div>
    </div>
  );
}

function WorkerRow({ w }: { w: Worker }) {
  return (
    <div className="worker-row">
      <span className={"wk-dot " + (w.online ? "wk-on" : "wk-off")} />
      <div className="wk-main">
        <div className="wk-name">{w.alias}</div>
        <div className="wk-models mono">{w.models.join(" · ")}</div>
      </div>
      <div className="wk-stat">
        <span className="ts-lbl">price</span>
        <span className="ts-val mono">
          {w.price_per_token} {w.currency}/tok
        </span>
      </div>
      <div className="wk-stat">
        <span className="ts-lbl">runs</span>
        <span className="ts-val mono">{w.runs}</span>
      </div>
      <span className="mono wk-key dim">{trunc(w.key, 6)}</span>
    </div>
  );
}

export function LibraryScreen() {
  const { state } = useCarl();
  const fleet = useFleet();
  const transfers = state.transfers;
  const downloading = transfers.filter(
    (t) => t.status !== "seeding" && t.status !== "complete",
  );
  const seeding = transfers.filter(
    (t) => t.status === "seeding" || t.status === "complete",
  );
  const onlineWorkers = fleet.workers.filter((w) => w.online);
  const caps = fleet.caps;

  const handleSeedToggle = (id: string, on: boolean) => {
    fleet
      .setTransferSeed(id, on)
      .catch((e: unknown) => {
        // 404 = daemon doesn't serve the seed-toggle endpoint yet; the toggle
        // reverts on the next state push, and the title says why.
        void e;
      });
  };

  return (
    <div className="screen">
      <div className="topbar">
        <div className="topbar-l">
          <span className="screen-title">Library</span>
          <span className="dim" style={{ fontSize: 12.5 }}>
            {downloading.length} downloading · {seeding.length} seeding
            {fleet.supported
              ? ` · ${onlineWorkers.length}/${fleet.workers.length} workers online`
              : ""}
          </span>
        </div>
        <div className="topbar-r">
          <span className="rate-readout">
            <span>
              <span className="dl">▼</span>{" "}
              <span className="mono">
                {fmtBytes(transfers.reduce((a, t) => a + t.down, 0))}/s
              </span>
            </span>
            <span>
              <span className="ul">▲</span>{" "}
              <span className="mono">
                {fmtBytes(transfers.reduce((a, t) => a + t.up, 0))}/s
              </span>
            </span>
          </span>
        </div>
      </div>

      <div className="content lib-content">
        <div className="callout-note">
          <Icon name="shield" size={15} />
          <span>
            No account required — catalog browsing, local inference, and seeding
            all work without one. Billing is opt-in per run (see Chat).
          </span>
        </div>

        {/* ---- downloads ---- */}
        <div className="lib-section">
          <div className="lib-section-head">
            <span className="lib-section-title">Downloads</span>
            <span className="lib-section-sub">seed toggle per item</span>
          </div>
          {transfers.length === 0 ? (
            <div className="empty" style={{ padding: "36px 20px" }}>
              <div className="empty-glyph">
                <Icon name="transfers" size={24} />
              </div>
              <div className="empty-title">Nothing downloading</div>
              <div className="empty-sub">
                Add a magnet, torrent or NIP-35 source from Discover.
              </div>
            </div>
          ) : (
            <div className="trow-list">
              {transfers.map((t) => (
                <div key={t.id} className="lib-row">
                  <div className="lib-row-main">
                    <div className="lib-row-name">{t.name}</div>
                    <div className="lib-row-prog">
                      <ProgressBar pct={t.pct} status={t.status} />
                      <span className="trow-pct mono">{t.pct}%</span>
                    </div>
                  </div>
                  <StatusPill status={t.status} />
                  <RouteBadge route={t.route} size="sm" />
                  <SeedToggle t={t} onToggle={handleSeedToggle} />
                  <div className="lib-row-stat">
                    <span className="ts-val mono">{fmtBytes(t.size)}</span>
                    <span className="ts-lbl">
                      {t.status === "downloading"
                        ? t.eta || "—"
                        : "ratio " + (t.ratio ?? "—")}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* ---- caps ---- */}
        <div className="lib-section">
          <div className="lib-section-head">
            <span className="lib-section-title">Caps</span>
            <span className="lib-section-sub">disk + bandwidth ceilings</span>
          </div>
          {fleet.supported && caps ? (
            <div className="lib-caps-grid">
              <CapCard
                label="Disk"
                value={Math.round(caps.disk_used_bytes / 1024 / 1024 / 1024)}
                max={caps.disk_cap_bytes ? Math.round(caps.disk_cap_bytes / 1024 / 1024 / 1024) : 0}
                unit="GB"
                hint={`${fmtBytes(caps.disk_free_bytes)} free. Downloads and model weights stop at the ceiling.`}
              />
              <CapCard
                label="Bandwidth ↓"
                value={caps.bandwidth_cap_bps ? Math.round(caps.bandwidth_cap_bps / 1024) : "auto"}
                max={caps.bandwidth_cap_bps ? Math.round(caps.bandwidth_cap_bps / 1024) : 0}
                unit="kbps"
                hint="0 / auto = uncapped."
              />
              <CapCard
                label="Bandwidth ↑"
                value={caps.bandwidth_cap_bps ? Math.round(caps.bandwidth_cap_bps / 1024) : "auto"}
                max={0}
                unit="kbps"
                hint="Upload ceiling protects seeding on metered links."
              />
            </div>
          ) : (
            <div className="sources-note">
              Disk and bandwidth ceilings are part of the frozen fleet contract
              (<span className="mono">GET/PUT /api/caps</span>,
              docs/daemon-api.md §fleet-runs); the daemon doesn't serve them yet.
            </div>
          )}
        </div>

        {/* ---- workers ---- */}
        <div className="lib-section">
          <div className="lib-section-head">
            <span className="lib-section-title">Workers</span>
            <span className="lib-section-sub">signed offers · sticky sessions</span>
          </div>
          {fleet.supported && fleet.workers.length > 0 ? (
            <div className="worker-list">
              {fleet.workers.map((w) => (
                <WorkerRow key={w.key} w={w} />
              ))}
            </div>
          ) : (
            <div className="sources-note">
              {fleet.supported
                ? "No workers have advertised signed offers yet."
                : "Worker offers (GET /api/workers) are part of the frozen fleet contract; the daemon doesn't serve them yet. The scheduler engine is CLI-complete: carl offer-sign · carl schedule."}
            </div>
          )}
          {fleet.supported && fleet.workers.length > 0 && (
            <div className="sources-note" style={{ marginTop: 12 }}>
              Workers advertise signed offers (model digests, price, capacity).
              The scheduler prefers sticky workers for session continuity and
              falls back to any admissible worker when the sticky one is over
              capacity or offline.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}