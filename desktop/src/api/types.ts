// Mirrors the carl daemon JSON contract (docs/daemon-api.md).

export type Route = "direct" | "proxy" | "tor" | "i2p";
export type Status =
  | "downloading"
  | "seeding"
  | "complete"
  | "metadata"
  | "stalled"
  | "connecting"
  | "no_peers";
export type SourceKind = "tracker" | "dht" | "nostr";

export interface Transfer {
  id: string;
  name: string;
  hash: string;
  magnet: string;
  status: Status;
  route: Route;
  sources: SourceKind[];
  pct: number;
  size: number | null;
  down: number;
  up: number;
  eta: string;
  peers: number;
  seeds: number;
  /** BEP 9 metadata pieces received / total during magnet bootstrap; both 0
   *  once metadata is in or for a non-magnet source. */
  metaHave: number;
  metaTotal: number;
  ratio: number | null;
  onion: string | null;
  fileRows: FileEntry[];
  peerRows: Peer[];
  sourceRows: Source[];
}

/** One peer in a transfer's Peers detail tab. */
export interface Peer {
  addr: string;
  port: number;
  client: string;
  down: number;
  up: number;
  pct: number;
  flags: string;
  onion: boolean;
}

/** One file in a transfer's Files detail tab. */
export interface FileEntry {
  name: string;
  size: number;
  pct: number;
  prio: "normal" | "high" | "skip";
}

/** One source row in the Sources detail tab (tracker / DHT / Nostr). */
export interface Source {
  kind: SourceKind;
  label: string;
  state: string;
  detail: string;
  interval: string;
}

export interface Relay {
  url: string;
  state: "connected" | "connecting" | "unreachable" | "configured";
  net: "clearnet" | "tor";
  events: number;
}

export interface Seed {
  id: string;
  name: string;
  visibility: Route;
  onion: string | null;
  size: number;
  upTotal: number;
  up: number;
  leechers: number;
  ratio: number;
  relays: number;
}

/** One torrent inside a followed publisher's mirror. */
export interface FollowTorrent {
  name: string;
  hash: string;
  state: "starting" | "downloading" | "seeding" | "failed";
  pct: number;
  peers: number;
  down: number;
  up: number;
}

/** A followed publisher: carl mirrors (downloads + reseeds) everything this
 *  pubkey announces via NIP-35. */
export interface Follow {
  id: string;
  npub: string;
  route: Route;
  dir: string;
  seeding: number;
  downloading: number;
  failed: number;
  torrents: FollowTorrent[];
}

export type DriveRole = "publisher" | "subscriber";
export type DriveRoute = "direct" | "i2p";
/** A drive file's sync phase. Maps onto the shared status-pill vocabulary
 *  (seeding→green, downloading→violet, starting→amber, paused→neutral,
 *  failed→red) via PHASE_META in Drive.tsx. */
export type DrivePhase = "starting" | "downloading" | "seeding" | "paused" | "failed";

/** One file inside a synced drive. `path` is flat in v1 (== filename) but the
 *  directory view still splits it on "/" so nested indexes render correctly. */
export interface DriveFile {
  path: string;
  size: number;
  phase: DrivePhase;
  info_hash: string;
}

/** A Nostr-synced folder (kind-30035 index). A publisher watches + seeds a
 *  folder and posts a signed index; subscribers mirror it. The daemon pushes
 *  drives in the 1s WS full-state under `drives` (same shape as
 *  GET /api/drives). `trash` is optional (older daemons omit it). */
export interface Drive {
  id: string;
  role: DriveRole;
  name: string;
  dir: string;
  route: DriveRoute;
  author: string | null;
  also: string[];
  files: DriveFile[];
  file_count: number;
  trash?: number;
}

export interface Identity {
  npub: string;
}

/** Health of the configured SOCKS proxy on the proxy/tor route. */
export interface ProxyHealth {
  state:
    | "disabled"
    | "checking"
    | "ok"
    | "not_running"
    | "timeout"
    | "rejected";
  endpoint: string;
  detail: string;
}

export interface Settings {
  route: Route;
  socks: string;
  relays: string[];
  downloadDir: string;
  listenPort: number;
  maxActive: number;
  peerLimit: number;
  publishNip35: boolean;
}

export interface CreateTorrentResult {
  /** Absolute path of the .torrent written on disk. */
  path: string;
  /** info-hash, lowercase hex (40 chars). */
  infoHash: string;
  /** Total size of the source content, bytes. */
  size: number;
  /** Number of files included. */
  files: number;
}

export interface DiscoverResult {
  id: string;
  title: string;
  hash: string;
  size: number;
  files: number;
  trackers: number;
  desc: string;
  verified: boolean;
  relays: string[];
  author: string;
  age: string;
}

export interface AppState {
  transfers: Transfer[];
  seeds: Seed[];
  follows: Follow[];
  drives: Drive[];
  relays: Relay[];
  proxy: ProxyHealth;
  identity: Identity;
  settings: Settings;
}

export const emptyState: AppState = {
  transfers: [],
  seeds: [],
  follows: [],
  drives: [],
  relays: [],
  proxy: { state: "disabled", endpoint: "", detail: "" },
  identity: { npub: "" },
  settings: {
    route: "direct",
    socks: "",
    relays: [],
    downloadDir: "",
    listenPort: 0,
    maxActive: 0,
    peerLimit: 0,
    publishNip35: false,
  },
};

// ── Fleet run contract (docs/daemon-api.md §fleet-runs) ───────────────────
// The daemon does not serve these endpoints yet — the UI treats a 404 as
// "fleet not wired" and shows an honest empty state (house pattern: frozen
// contract first, daemon wiring lands after, see the follow-ups list).

export type RunState =
  | "queued"
  | "verifying"
  | "waiting_for_seed"
  | "streaming"
  | "complete"
  | "cancelled"
  | "truncated"
  | "tool_failure"
  | "failed";

export type RunBackend = "local" | "remote";

/** The four independent evidence badges (src/badges.zig). */
export type EvidenceBadgeKind =
  | "catalog_anchored"
  | "file_verified"
  | "worker_identity"
  | "replay_verified";

export interface EvidenceBadge {
  kind: EvidenceBadgeKind;
  detail: string;
}

export interface RunReceipt {
  /** Amount actually billed, in `currency` minor-unit-free float. */
  billed: number;
  currency: string;
  /** The cap that was in force for this run. */
  cap: number;
  tokens_in: number;
  tokens_out: number;
  price_per_token: number;
  /** Worker receipt signature (hex). */
  sig: string;
}

export interface RunJob {
  id: string;
  /** HF repo id or local lane model id. */
  model: string;
  /** Exact pinned revision the run gate verified. */
  revision: string;
  backend: RunBackend;
  state: RunState;
  prompt: string;
  /** Accumulated output; grows while `streaming`. */
  output: string;
  badges: EvidenceBadge[];
  receipt: RunReceipt | null;
  /** Set on failed / tool_failure / cancelled. */
  error?: string;
  created_at: number;
  updated_at: number;
}

export interface Worker {
  /** Hex worker public key (prefix-shown in the UI). */
  key: string;
  alias: string;
  online: boolean;
  /** Model digests the worker currently offers. */
  models: string[];
  price_per_token: number;
  currency: string;
  runs: number;
}

export interface BillingSettings {
  opt_in: boolean;
  /** Hard ceiling per run; a quote above this is rejected pre-dispatch. */
  max_per_run: number;
  currency: string;
}

export interface Caps {
  disk_cap_bytes: number | null;
  bandwidth_cap_bps: number | null;
  disk_used_bytes: number;
  disk_free_bytes: number;
}
