// library.jsx — Library screen: downloads + seed toggles, disk/bandwidth caps, active workers

const MOCK_WORKERS = [
  {
    key: "03f9…a1c2",
    alias: "gfx1151-lane",
    online: true,
    models: ["qwen4-abliterated", "deepseek-v4.1-flash"],
    pricePer1k: "0.00012 BTC",
    runs: 128,
    sticky: true,
  },
  {
    key: "02b7…9e40",
    alias: "tf-resident-8008",
    online: false,
    models: ["deepseek-v4.1-flash"],
    pricePer1k: "0.00009 BTC",
    runs: 64,
    sticky: false,
  },
  {
    key: "051c…77d3",
    alias: "qwen4-prod",
    online: true,
    models: ["qwen4-abliterated"],
    pricePer1k: "0.00015 BTC",
    runs: 12,
    sticky: false,
  },
];

const MOCK_CAPS = {
  diskCapGb: 500,
  diskUsedGb: 214,
  bwDownKbps: 0,     // 0 = uncapped
  bwUpKbps: 2048,
};

function SeedToggle({ on }) {
  const [state, setState] = React.useState(on);
  return (
    <button
      className={"sw-switch" + (state ? " on" : "")}
      onClick={() => setState(!state)}
      title={state ? "Seeding — click to stop" : "Not seeding — click to seed"}
    >
      <span className="sw-knob" />
    </button>
  );
}

function CapRow({ label, value, max, unit, hint }) {
  const pct = max > 0 ? Math.min(100, Math.round((value / max) * 100)) : 0;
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
          <div className={"cap-bar-fill" + (nearCap ? " cap-bar-warn" : "")} style={{ width: pct + "%" }} />
        </div>
      )}
      {hint && <div className="cap-hint">{hint}</div>}
    </div>
  );
}

function WorkerRow({ w }) {
  return (
    <div className="worker-row">
      <span className={"wk-dot " + (w.online ? "wk-on" : "wk-off")} />
      <div className="wk-main">
        <div className="wk-name">
          {w.alias}
          {w.sticky && <span className="wk-sticky">sticky</span>}
        </div>
        <div className="wk-models mono">{w.models.join(" · ")}</div>
      </div>
      <div className="wk-stat">
        <span className="ts-lbl">price</span>
        <span className="ts-val mono">{w.pricePer1k}/1k</span>
      </div>
      <div className="wk-stat">
        <span className="ts-lbl">runs</span>
        <span className="ts-val mono">{w.runs}</span>
      </div>
      <span className="mono wk-key dim">{w.key}</span>
    </div>
  );
}

function LibraryScreen() {
  const [caps, setCaps] = React.useState(MOCK_CAPS);
  const downloading = TRANSFERS.filter((t) => t.status === "downloading" || t.status === "metadata");
  const seeding = TRANSFERS.filter((t) => t.status === "seeding" || t.status === "complete");
  const onlineWorkers = MOCK_WORKERS.filter((w) => w.online);

  return (
    <div className="screen">
      <div className="topbar">
        <div className="topbar-l">
          <span className="screen-title">Library</span>
          <span className="dim" style={{ fontSize: 12.5 }}>
            {downloading.length} downloading · {seeding.length} seeding · {onlineWorkers.length}/{MOCK_WORKERS.length} workers online
          </span>
        </div>
        <div className="topbar-r">
          <span className="rate-readout">
            <span><span className="dl">▼</span> <span className="mono">18.4 MB/s</span></span>
            <span><span className="ul">▲</span> <span className="mono">2.1 MB/s</span></span>
          </span>
        </div>
      </div>

      <div className="content lib-content">
        {/* ---- no account wall note ---- */}
        <div className="callout-note" style={{ marginBottom: 18 }}>
          <Icon name="shield" size={15} />
          <span>
            No account required — catalog browsing, local inference, and seeding all work
            without one. Billing is opt-in per run (see Chat).
          </span>
        </div>

        {/* ---- downloads ---- */}
        <div className="lib-section">
          <div className="lib-section-head">
            <span className="lib-section-title">Downloads</span>
            <span className="lib-section-sub">seed toggle per item</span>
          </div>
          <div className="trow-list">
            {TRANSFERS.map((t) => (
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
                <div className="lib-seed-cell">
                  <span className="ts-lbl">seed</span>
                  <SeedToggle on={t.status === "seeding" || t.status === "complete"} />
                </div>
                <div className="lib-row-stat">
                  <span className="ts-val mono">{fmtBytes(t.size)}</span>
                  <span className="ts-lbl">{t.status === "downloading" ? (t.eta || "—") : "ratio " + (t.ratio ?? "—")}</span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* ---- caps ---- */}
        <div className="lib-section">
          <div className="lib-section-head">
            <span className="lib-section-title">Caps</span>
            <span className="lib-section-sub">disk + bandwidth ceilings</span>
          </div>
          <div className="lib-caps-grid">
            <CapRow
              label="Disk"
              value={caps.diskUsedGb}
              max={caps.diskCapGb}
              unit="GB"
              hint="Model weights and torrents stop downloading when the ceiling is reached."
            />
            <CapRow
              label="Bandwidth ↓"
              value={caps.bwDownKbps === 0 ? "auto" : caps.bwDownKbps}
              max={0}
              unit="kbps"
              hint="0 = uncapped."
            />
            <CapRow
              label="Bandwidth ↑"
              value={caps.bwUpKbps}
              max={4096}
              unit="kbps"
              hint="Upload ceiling protects seeding on metered links."
            />
          </div>
        </div>

        {/* ---- workers ---- */}
        <div className="lib-section">
          <div className="lib-section-head">
            <span className="lib-section-title">Workers</span>
            <span className="lib-section-sub">signed offers · sticky sessions</span>
          </div>
          <div className="worker-list">
            {MOCK_WORKERS.map((w) => <WorkerRow key={w.key} w={w} />)}
          </div>
          <div className="sources-note" style={{ marginTop: 12 }}>
            Workers advertise signed offers (model digests, price, capacity). The scheduler
            prefers sticky workers for session continuity and falls back to any admissible
            worker when the sticky one is over capacity or offline.
          </div>
        </div>
      </div>
    </div>
  );
}

Object.assign(window, { LibraryScreen, MOCK_WORKERS, MOCK_CAPS });