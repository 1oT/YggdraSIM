---
title: CLI Matrix
tags:
  - reference
  - cli
---
<!--
SPDX-License-Identifier: GPL-3.0-or-later
Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# CLI Matrix

Every operator surface, every launch form, and every piping pattern the
repository ships. Details live on each subsystem page; this table is the
lookup.

## Installed command to documentation

Where each shipped command is written up. The module form and a one-line
description of every command are in the generated table at the end of this
page.

| Installed command | Read about it in |
| --- | --- |
| `yggdrasim`, `yggdrasim-cli` | [Registry and Launcher](../internals/registry-and-launcher.md) |
| `yggdrasim-gui`, `yggdrasim-desktop`, `yggdrasim-web-server` | [Universal GUI Command Center](../subsystems/gui-command-center.md) |
| `yggdrasim-scp03` | [SCP03 Admin Shell](../subsystems/scp03.md) |
| `yggdrasim-scp80` | [SCP80 OTA Shell](../subsystems/scp80.md) |
| `yggdrasim-ota-local` | [SCP80 OTA Shell: Local OTA platform](../subsystems/scp80.md#local-ota-platform) |
| `yggdrasim-scp11` | [SCP11 Family](../concepts/rsp-architecture.md) |
| `yggdrasim-scp11-live` | [SCP11 eSIM Management Relay](../subsystems/scp11-live.md) |
| `yggdrasim-scp11-relay` | [SCP11 Test Compatibility Namespace](../subsystems/scp11-test.md) |
| `yggdrasim-scp11-local-access` | [SCP11 Local Access](../subsystems/scp11-local-access.md) |
| `yggdrasim-scp11-eim-local` | [SCP11 eIM Local](../subsystems/scp11-eim-local.md) |
| `yggdrasim-hil-bridge`, `yggdrasim-hil-supervisor` | [HIL Bridge](../subsystems/hil-bridge.md) |
| `yggdrasim-card-bridge` | [Card Bridge](../subsystems/card-bridge.md) |
| `yggdrasim-lab-agent`, `yggdrasim-lab` | [Remote Lab](../subsystems/remote-lab.md) |
| `yggdrasim-profile-package`, `yggdrasim-profile-autoload` | [Profile Package](../subsystems/profile-package.md) |
| `yggdrasim-apdu-fuzzer` | [APDU Mutation Fuzzer](../subsystems/apdu-fuzzer.md) |
| `yggdrasim-apdu-dissect` | [APDU Dissector](../subsystems/apdu-dissector.md) |
| `yggdrasim-eum-diag` | [EUM Diagnostics](../subsystems/eum-diagnostics.md) |
| `yggdrasim-suci-tool` | [SUCI Tool](../subsystems/suci-tool.md) |
| `yggdrasim-asn1`, `yggdrasim-card-clone`, `yggdrasim-hil-reset`, `yggdrasim-hil-modem-diag` | [Command Suite section 12](command-suite.md#12-standalone-helper-commands) |
| `yggdrasim-session-diff` | [Diff Two Session Recordings](../how-to/diff-two-session-recordings.md) |
| `yggdrasim-mcp` | [Run the MCP Server](../how-to/run-the-mcp-server.md) |
| `yggdrasim-yggdracore` | [3GPP NAA](../concepts/3gpp-naa.md), [Operator Surfaces](../operator-surfaces.md) |

## Non-interactive patterns

Most shells expose one or more of these forms. Check the subsystem page for
specifics.

| Pattern | Effect |
| --- | --- |
| `--cmd "A; B; EXIT"` | semicolon-separated one-shot run |
| `--stdin` with here-doc | multi-line script run |
| `script <path>` inside shell | execute a saved script file |
| report / export mode | emits YAML or filesystem dump |

## Main launcher flags

| Flag | Meaning |
| --- | --- |
| `--debug` | elevate module log levels to debug globally |
| `--verbose` | alias for `--debug` in most contexts |
| `--card-backend reader\|sim` | route card work to the PC/SC reader (default) or the in-process simulator |
| `--sim-eim-identity <path>` | pin the simulated card's BF55 eIM identity |
| `--sim-isdr-config <path>` | seed the simulated ISD-R / eUICC personality |
| `--sim-quirks <path>` | quirks override for the simulated SIM |
| `--sim-euicc-store <dir>` | persistent EID-scoped eUICC state root |
| `--sim-profile-store <dir>` | persisted simulated-profile artifacts directory |
| `--sim-import-profile <path>` | import a DER / BIN / hex / SAIP-JSON / `profile_image.json` before launch |
| `--sim-import-enable` | enable the imported simulated profile immediately |
| `--open-pcap <path>` | open a saved `.pcap` / `.pcapng` in the HIL decoded-APDU TUI (offline review; no bridge, no supervisor, no FIFO) |
| `--keybag <path>` | optional keybag JSON paired with `--open-pcap`; unwraps SCP03 / SCP11c secure-messaging APDUs inline |
| `--card-bridge` | start the local PC/SC Card Bridge daemon from the unified launcher and exit when it stops |
| `--card-bridge-host <addr>` / `--card-bridge-port <n>` | bind address / port for the Card Bridge daemon |
| `--card-bridge-reader-index <n>` / `--card-bridge-reader-name <text>` | select the PC/SC reader to publish |
| `--card-bridge-token-file <path>` / `--card-bridge-no-token` | choose bearer-token storage, or disable auth for loopback-only testing |
| `--card-bridge-audit` / `--card-bridge-audit-full-apdu` | enable header-only audit records, or full APDU hex for test-card forensics |
| `--card-bridge-apdu-timeout-ms <n>` | PC/SC APDU timeout for the published reader |
| `--card-bridge-pcsc-share-mode shared\|exclusive` | PC/SC sharing mode for the published reader |
| `--gui` | launch the desktop Universal GUI Command Center (requires the `[gui]` extra) |
| `--web-server` | launch the FastAPI Universal GUI variant (requires the `[gui-server]` extra) |
| `--host <addr>` / `--port <n>` | bind address / port for `--web-server` |
| `--token-file <path>` | persisted bearer-token file for the web server |
| `--tls-cert <path>` / `--tls-key <path>` | optional TLS material for the web server |
| `--tls-self-signed` | generate an in-memory self-signed certificate for the web server |

## HIL pcap replay + keybag export quick reference

| Tool | Command |
| --- | --- |
| Offline replay (TUI) | `python main/main.py --open-pcap capture.pcapng [--keybag capture.keys.json]` |
| Offline replay (menu) | `python main/main.py` → `[B]` → `[3] Open saved .pcap` |
| SCP03 keybag export | SCP03 shell, after `AUTH-SD`: `EXPORT-KEYBAG [path.keys.json] [label]` |
| SCP11 Local Access keybag export (shell) | `EXPORT-KEYBAG [path.keys.json] [label]` after any BSP-building verb |
| SCP11 Local Access keybag export (CLI) | `python -m SCP11.local_access --dump-keybag path.keys.json` |
| SCP11 relay keybag export | `python -m SCP11.live --dump-keybag ...` is a **no-op stub** -- relay-mode BSP keys never reach the host |

## One-shot examples

```bash
python -m SCP11.live --cmd "DISCOVER; STATUS; LIST; EXIT"
python -m SCP11.local_access --stdin <<'EOF'
PROFILE Workspace/LocalSMDPP/profile/test_profile.txt
METADATA Workspace/LocalSMDPP/profile/metadata/test_metadata.json
LOAD-PROFILE
EXIT
EOF
python -m SCP80 --cmd "iccid 8988...; show; exit"
python -m Tools.ProfilePackage --cmd "USE profile.der; LINT --strict; EXIT"
```

## Environment variables

| Variable | Effect |
| --- | --- |
| `YGGDRASIM_RUNTIME_ROOT` | force a specific runtime root directory |
| `YGGDRASIM_CARD_BACKEND` | preselect `reader` / `sim` when no `--card-backend` is passed |
| `YGGDRASIM_FLAVOR` | force `clean` / `full` / `source` when probing from a shared tree |
| `YGGDRASIM_5GCORE_MODE` | `stub` lets `yggdrasim-yggdracore` serve the stub AUSF; `off` (the default) keeps YggdraCore library-only |
| `YGGDRASIM_SIM_BEHAVIOUR_PROFILE` | card-behaviour profile the simulator loads; `none` disables it |
| `YGGDRASIM_5GCORE_HOST` / `YGGDRASIM_5GCORE_PORT` | bind address / port for the YggdraCore stub AUSF |
| `YGGDRASIM_5GCORE_ALLOW_NONLOOPBACK` | permit a non-loopback bind for the stub AUSF (sealed lab only) |
| `YGGDRASIM_5GCORE_TOKEN_FILE` | read the stub-AUSF bearer token from this file |
| `YGGDRASIM_5GCORE_NO_TOKEN` | disable stub-AUSF bearer auth; refused for a non-loopback bind |
| `YGGDRASIM_EUM_SESSION_KEYS` | session-key staging for the EUM diagnostics dissector |
| `GNUPGHOME` | pick the gpg home directory when inventory crypto is enabled |

## Related pages

- [Operator Surfaces](../operator-surfaces.md)
- [Getting Started](../getting-started.md)
- [HIL Bridge -- offline pcap replay](../subsystems/hil-bridge.md#offline-pcap-replay)
- [Replay a HIL pcap offline](../how-to/replay-hil-pcap-offline.md)
- `guides/CLI_AND_PIPING_GUIDE.md`

<!-- cli-matrix:start -->

| Installed command | Module form | Description |
| --- | --- | --- |
| `yggdrasim` | `python main/main.py` | Launcher menu: subsystem dispatch, Card Bridge menu, guides, env-flag editor. |
| `yggdrasim-apdu-dissect` | `python -m Tools.ApduDissector` | Bundled GSMTAP SIM dissector: decode a capture with tshark, install the Lua, print its path. |
| `yggdrasim-apdu-fuzzer` | `python -m Tools.ApduFuzz` | Opt-in, allow-listed APDU mutation fuzzer for eUICC research. |
| `yggdrasim-asn1` | `python -m Tools.Asn1TlvDecode` | ASN.1 / BER-TLV decoder; renders pasted hex as JSON and value notation. |
| `yggdrasim-card-bridge` | `python -m Tools.CardBridge` | Loopback PC/SC-to-HTTP APDU bridge for SSH-forwarded remote-card workflows. |
| `yggdrasim-card-clone` | `python -m Tools.CardClone` | Chart a card's behaviour into a profile the simulator replays; read-only probe. |
| `yggdrasim-cli` | `python main/main.py` | Alias of `yggdrasim`; the same launcher menu. |
| `yggdrasim-desktop` | `python main/main.py --gui` | The same desktop GUI under `[project.gui-scripts]`, so Windows starts it without a console. |
| `yggdrasim-eum-diag` | `python -m Tools.EumDiag` | EUM / SM-DP+ diagnostics: session-key staging and the BF36 BPP Lua dissector. |
| `yggdrasim-gui` | `python main/main.py --gui` | Desktop GUI: the loopback server plus a pywebview window. |
| `yggdrasim-hil-bridge` | `python -m Tools.HilBridge.main` | SIMtrace2-backed HIL bridge (direct). |
| `yggdrasim-hil-modem-diag` | `python -m Tools.HilBridge.modem_diag` | Modem-side SIM log from a Qualcomm DIAG port, mirrored into the HIL GSMTAP stream. |
| `yggdrasim-hil-reset` | `python -m Tools.HilBridge.device_reset` | Remote equivalent of the SIMtrace2 reset button. |
| `yggdrasim-hil-supervisor` | `python -m Tools.HilBridge.supervisor` | HIL supervisor that manages the bridge and remsim-client lifecycle. |
| `yggdrasim-lab` | _(installed command only)_ | Operator-side Remote Lab client: list rigs, reserve, release, heartbeat. |
| `yggdrasim-lab-agent` | `python -m yggdrasim_common.remote_lab.agent` | Remote Lab agent: rig inventory, exclusive sessions, one session relay per rig. |
| `yggdrasim-mcp` | `python -m Tools.YggdraMCP.server` | Domain MCP server: APDU, TLV, spec, identifier and PC/SC tools; needs the mcp extra. |
| `yggdrasim-ota-local` | `python -m SCP80.ota_local` | Local OTA platform: SCP80 and SCP81 operation queues per card, PoRs, counters, Remote Administration Server. |
| `yggdrasim-profile-autoload` | `python -m Tools.ProfilePackage.simcard_watch` | Polling watcher that auto-opens fresh SIMCARD profiles in the SAIP tooling. |
| `yggdrasim-profile-package` | `python -m Tools.ProfilePackage` | SAIP / UPP shell, saip-tool bridge, lint engine, JSON↔DER transcode. |
| `yggdrasim-scp03` | `python -m SCP03` | GlobalPlatform-style admin shell, card transport, TLV/CAP decoders, SGP.22 helpers. |
| `yggdrasim-scp11` | `python -m SCP11` | Thin facade; live SGP.22 types re-exported from SCP11.live. |
| `yggdrasim-scp11-eim-local` | `python -m SCP11.eim_local` | eIM-local package authoring, hotfolders, handover, and direct-card tooling. |
| `yggdrasim-scp11-live` | `python -m SCP11.live` | eSIM management relay: orchestrator, PC/SC or relay APDU, ES9+, STK/proactive handling. |
| `yggdrasim-scp11-local-access` | `python -m SCP11.local_access` | Local ISD-R / metadata codec / certificate helpers for on-card flows. |
| `yggdrasim-scp11-relay` | `python -m SCP11.relay` | Compatibility namespace aliasing SCP11.live; opens the eSIM management relay. |
| `yggdrasim-scp80` | `python -m SCP80` | OTA SMS-SC / CAT-TP style scripting and smart decoding. |
| `yggdrasim-session-diff` | `python -m yggdrasim_common.session_diff` | Diffs the APDU traces of two shell session recordings. |
| `yggdrasim-suci-tool` | `python -m Tools.SuciTool` | SUCI-related helper shell. |
| `yggdrasim-web-server` | `python main/main.py --web-server` | The GUI server headless, no webview; a browser connects to it. |
| `yggdrasim-yggdracore` | `python -m Tools.YggdraCore.http_app` | YggdraCore stub AUSF over loopback HTTP; bearer-authenticated. |

<!-- cli-matrix:end -->
