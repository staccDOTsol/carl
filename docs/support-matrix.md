# carl support matrix — Stage 3 line 49

Generated 2026-12-14 from actual builds/tests on the build box (Windows 11 x64
host, WSL2 Ubuntu-24.04, Zig 0.16.0 both sides). **Every row is a measured
result, not a promise.** Regenerate with the commands at the bottom.

## 1. Engine targets (carl CLI/daemon)

| Target | Status | Evidence (this build) |
|---|---|---|
| **Linux x64 (musl, static)** | SUPPORTED — packaged | `dist/carl-0.3.2-linux-x64-musl.tar.gz` sha256 `800350464405857cd72e367bb05c4003b2d538af99a7c6bd254db14d6be40854`; engine sha256 `dacbeabd8bc19590b8f80fe0903924850c19092e3575779a852b7bed6516ca25` (27,666,360 B, static ELF); `--version`/`--help` run clean on WSL2; built by `scripts/package_desktop.sh` (`-Doptimize=ReleaseSafe -Dtarget=x86_64-linux-musl`) |
| **Windows x64** | SUPPORTED via WSL2 interop — packaged | `dist/carl-0.3.2-windows-x64.zip` sha256 `2aa0e02f505deed71ae7fe10477ddd17b6627afd40df718470331a15ed75c5f4`; contents: the same static Linux/musl engine + `carl.cmd` launcher + `SUPPORTED.md`; **verified end-to-end**: zip extracted fresh, `carl.cmd --version` run through `cmd.exe` → WSL interop → prints `carl 0.3.2`, rc=0 (`scripts/package_windows_zip.ps1` smoke test) |
| Windows x64 **native engine** | BLOCKED — explicit non-claim | Stage 0 line 15: Zig 0.16 Windows socket-model conflict (Winsock2 hand-rolled transport vs `std.Io.net` AFD/DeviceIoControl backend; `std.posix`=HANDLE/void on Windows). Fix = transport rewrite, tracked, not shipped |
| macOS arm64, Linux arm64 | NOT BUILT yet | Spec §7 final targets; §8.5 extends desktop builds "only with install-and-chat receipts" |

The two packaged targets above are the **two dissimilar desktop targets**
required by spec §8.3 (Linux x64 native-static vs Windows x64 WSL-interop).

## 2. Test suite (build box, 2026-12-14)

| Suite | Result |
|---|---|
| `zig build test` (WSL, Zig 0.16.0) | exit 0 |
| lib test binary direct run (`--seed=0x1`) | **All 534 tests passed** |
| exe test binary direct run | **All 3 tests passed** |

(The `failed command: ...test --listen=-` lines in green WSL logs are a Zig
0.16 stdin-runner IPC artifact — verified by direct binary runs above.)

## 3. Inference backends — TensorFold local lanes (measured 2026-12-14 ~14:20 UTC)

Probed with `scripts/tf_lane_check.sh` (real `/v1/models` + real completion,
temperature 0, "Reply with exactly: OK"):

| Lane | State at check time | Measured |
|---|---|---|
| `127.0.0.1:8009` | **up** — serves `qwen4-abliterated`, context 131072 | completion `OK`, finish_reason `stop`, 2 completion tokens, 242 ms wall, **8.26 tok/s** (cold micro-request; sustained rates are higher — the matrix records only what this probe measured) |
| `127.0.0.1:8008` | down at check time | — |

Lane membership rotates (`C:\tf-rocm\lane-switch.ps1`, supervised by
`lane-watchdog.ps1`); this matrix reports what was served **at check time**
and does not claim a permanent model↔port binding. GPU: AMD gfx1151 (HIP),
TensorFold servers.

**Non-claim:** no statement that any particular HF checkpoint runs on any
backend beyond the rows above; new backend/checkpoint support requires a new
measured row (support matrix from tests, per spec §7).

## 4. E2E suites (last verified — see BUILDLOG.md for per-line detail)

| Suite | Last result |
|---|---|
| replay_report_e2e.sh | 48/48 (2026-12-14) |
| p4i_e2e.sh | 36/36 (2026-12-14) |
| scheduler_e2e.sh | 91/91 (2026-12-13) |
| request_e2e.sh | 39/39 (2026-12-13) |
| badges_e2e.sh | 10/10 (2026-12-13) |
| offer_e2e.sh | 27/27 (2026-12-13) |
| twoseed_e2e.sh | 36/36 (2026-12-13) |
| rungate_e2e.sh | 25/25 (2026-12-13) |
| hf_adopt_e2e.sh | 38/38 (2026-12-13) |
| resume_e2e.sh | 14/14 (2026-12-13) |
| nettrace_e2e.sh / tordown_e2e.sh | PASS / ALL_PASS (2026-12-12) |
| seedleech_e2e.sh / persist_e2e.sh | PASS (2026-12-12, live Tor onion) |
| mirror/trust/anchor E2E | PASS (2026-12-12) |

## 5. Standing non-claims

- BitTorrent **v1 only** — no BEP 52/v2 (docs/bep52-decision.md).
- No native Windows engine binary until the Stage 0 line-15 transport rewrite.
- No "all verified" aggregate badge — four independent badges only (badges.zig).
- No clearnet egress for discovery/payload (nettrace-proven); HF egress only in the standalone importer.

## Regenerate

```sh
# Linux target + provenance (WSL):
bash scripts/package_desktop.sh
# Windows target zip + cmd.exe smoke test (git-bash):
powershell.exe -ExecutionPolicy Bypass -File scripts/package_windows_zip.ps1 \
  -BinPath dist/carl-<ver>-linux-x64 -Version <ver> -GitRev <rev>
# TensorFold lanes (git-bash):
bash scripts/tf_lane_check.sh
# Suite (WSL):
zig build test && <direct-run both .zig-cache test binaries>
```
