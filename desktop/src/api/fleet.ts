// useFleet — fleet runs / workers / billing / caps state for the Chat and
// Library screens (docs/daemon-api.md §fleet-runs).
//
// The daemon does not serve the fleet endpoints yet. This hook owns the
// degradation rule: the first 404 flips `supported` to false and the screens
// render an honest "fleet not wired" state instead of fake data. Polling is
// HTTP-only (the state WebSocket carries torrent state, not runs); it speeds
// up to 2s while any run is active and idles at 10s.
import { useCallback, useEffect, useRef, useState } from "react";
import { DaemonClient, resolveConfig } from "./client";
import type { BillingSettings, Caps, RunJob, Worker } from "./types";

const ACTIVE_POLL_MS = 2000;
const IDLE_POLL_MS = 10_000;

export interface FleetState {
  /** False once an endpoint 404s — daemon fleet wiring hasn't landed. */
  supported: boolean;
  /** Daemon unreachable entirely. */
  offline: boolean;
  error: string | null;
  runs: RunJob[];
  workers: Worker[];
  billing: BillingSettings | null;
  caps: Caps | null;
}

const INITIAL: FleetState = {
  supported: true,
  offline: true,
  error: null,
  runs: [],
  workers: [],
  billing: null,
  caps: null,
};

function is404(e: unknown): boolean {
  return e instanceof Error && e.message.startsWith("404");
}

export function useFleet() {
  const [state, setState] = useState<FleetState>(INITIAL);
  const clientRef = useRef<DaemonClient | null>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const aliveRef = useRef(true);
  // Latest run list drives the poll interval without re-creating the effect.
  const runsRef = useRef<RunJob[]>([]);

  const load = useCallback(async () => {
    const c = clientRef.current;
    if (!c || !aliveRef.current) return;
    try {
      const [runs, workers, billing, caps] = await Promise.all([
        c.listRuns(),
        c.listWorkers(),
        c.getBilling(),
        c.getCaps(),
      ]);
      if (!aliveRef.current) return;
      runsRef.current = runs;
      setState({
        supported: true,
        offline: false,
        error: null,
        runs,
        workers,
        billing,
        caps,
      });
    } catch (e) {
      if (!aliveRef.current) return;
      if (is404(e)) {
        // Contract frozen, daemon side not wired — honest empty state.
        setState((s) => ({ ...s, supported: false, offline: false, error: null }));
      } else {
        setState((s) => ({ ...s, offline: true, error: String(e) }));
      }
    }
  }, []);

  useEffect(() => {
    aliveRef.current = true;
    let cancelled = false;

    async function tick() {
      if (cancelled || !aliveRef.current) return;
      await load();
      if (cancelled || !aliveRef.current) return;
      const active = runsRef.current.some((r) =>
        ["queued", "verifying", "waiting_for_seed", "streaming"].includes(r.state),
      );
      timerRef.current = setTimeout(tick, active ? ACTIVE_POLL_MS : IDLE_POLL_MS);
    }

    (async () => {
      try {
        const cfg = await resolveConfig();
        if (cancelled) return;
        clientRef.current = new DaemonClient(cfg);
        await tick();
      } catch {
        /* resolveConfig failed (no Tauri, no env) — stay offline */
      }
    })();

    return () => {
      cancelled = true;
      aliveRef.current = false;
      if (timerRef.current) clearTimeout(timerRef.current);
    };
  }, [load]);

  /** Start a run; returns the created job or throws (404 → not wired). */
  const startRun = useCallback(
    async (req: {
      model: string;
      revision?: string;
      prompt: string;
      backend: "local" | "remote";
      max_price?: number;
    }) => {
      const c = clientRef.current;
      if (!c) throw new Error("daemon not connected");
      const job = await c.startRun(req);
      await load();
      return job;
    },
    [load],
  );

  const cancelRun = useCallback(
    async (id: string) => {
      const c = clientRef.current;
      if (!c) throw new Error("daemon not connected");
      await c.cancelRun(id);
      await load();
    },
    [load],
  );

  const updateBilling = useCallback(
    async (patch: Partial<BillingSettings>) => {
      const c = clientRef.current;
      if (!c) throw new Error("daemon not connected");
      const next = await c.updateBilling(patch);
      setState((s) => ({ ...s, billing: next }));
      return next;
    },
    [],
  );

  const updateCaps = useCallback(async (patch: Partial<Caps>) => {
    const c = clientRef.current;
    if (!c) throw new Error("daemon not connected");
    const next = await c.updateCaps(patch);
    setState((s) => ({ ...s, caps: next }));
    return next;
  }, []);

  const setTransferSeed = useCallback(async (id: string, on: boolean) => {
    const c = clientRef.current;
    if (!c) throw new Error("daemon not connected");
    await c.setTransferSeed(id, on);
  }, []);

  return { ...state, startRun, cancelRun, updateBilling, updateCaps, setTransferSeed };
}