# carl Windows x64 package — support statement

## What this package is

| Field | Value |
|---|---|
| Target | Windows x64 (10/11) |
| Engine binary | `carl` — static Linux x64 (musl) ELF, run via WSL2 interop |
| Launcher | `carl.cmd` — translates its own directory to a WSL path and execs the binary |
| Native Windows engine build | **NOT included** — blocked, see below |

This is one of the two dissimilar desktop targets packaged for Stage 3 line 49
(spec §8.3). It is honest about its transport: the engine is the proven
Linux/musl build executed through WSL2 interop, not a native Win32 process.

## The native-build blocker (explicit non-claim)

Zig 0.16 has two incompatible Windows socket models: Winsock2 (`std.c.socket`,
what carl's transport hand-rolls: fcntl/connect/poll/getsockopt) and the
`std.Io.net` Threaded backend, which on Windows drives AFD kernel handles via
`DeviceIoControl`. A Winsock SOCKET cannot be driven by `io.vtable.netRead`.
Meanwhile `std.posix` on Windows is `std.c`: `fd_t`=HANDLE, `pollfd`=void,
`read`/`write`/`setsockopt` = compile errors. Fixing this is a transport-layer
rewrite (tracked as BUILDLOG Stage 0 line 15), not compat shims. Until it
lands, **no native Windows x64 engine binary is shipped or claimed**.

## Requirements

- WSL2 with any working distro (`wsl.exe --status` clean).
- Interop enabled (default). Tor: the engine reaches Tor over SOCKS/control
  ports; run tor on Windows (loopback is mirrored into WSL) or inside WSL.

## Usage

```bat
carl.cmd --version
carl.cmd download fixture.torrent --proxy socks5h://127.0.0.1:9050
```

Quote arguments containing spaces; they are passed through to bash.

## Verification performed at package time

- `carl.cmd --version` executed from `cmd.exe` after zip extraction →
  prints `carl <version>` (see build-info for the recorded run).
- Binary sha256 recorded in `build-info.json` next to the zip.
