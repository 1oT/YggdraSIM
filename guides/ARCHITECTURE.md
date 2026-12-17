<!--
SPDX-License-Identifier: GPL-3.0-or-later
Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# YggdraSIM Architecture

This document explains how YggdraSIM is organized, which subsystems depend on
each other, and how runtime state moves between shells, helpers, storage, and
optional encryption. For operator usage and launch commands, see the top-level
`../README.md`. For discoverable entry points and symbol names, see
`../yggdrasim_common/registry.py`.

## 1. Architectural intent

YggdraSIM keeps adjacent smart-card, eUICC, OTA, SCP11, and SAIP workflows in
one repository so that:

- the same operator can move between card administration, relay work, and
  profile-package tooling without leaving the workspace
- shared helpers stay local to the repository instead of being split across
  several packages
- state that belongs to a card, eUICC, or eIM identity can be stored once and
  reused by multiple modules

The architecture favors:

- interactive shells as the primary operator surface
- direct Python module entry points for automation
- repository-local shared helpers
- SQLite for mutable cross-module state
- plain files where manual review is still the correct interface

## 2. System context

```mermaid
flowchart LR
    Operator["Operator"] --> Launcher["main/main.py<br/>launcher (--card-backend, --gui, --web-server)"]

    Launcher --> SCP03["SCP03<br/>admin shell"]
    Launcher --> SCP80["SCP80<br/>OTA shell"]
    Launcher --> OtaLocal["SCP80.ota_local<br/>Local OTA platform"]
    Launcher --> Live["SCP11.live"]
    Launcher --> Local["SCP11.local_access"]
    Launcher --> EimLocal["SCP11.eim_local"]
    Launcher --> ProfileTool["Tools.ProfilePackage"]
    Launcher --> Suci["Tools.SuciTool"]
    Launcher --> Hil["Tools.HilBridge"]
    Launcher --> Fuzz["Tools.ApduFuzz"]
    Launcher --> Eum["Tools.EumDiag"]
    Launcher --> Gui["yggdrasim_common.gui_server"]
    Launcher --> CardBridge["Tools.CardBridge"]
    Mcp["Tools.YggdraMCP<br/>MCP server"] --> Backend
    Plugins["plugins/<br/>(opt-in)"] -. extend_target .-> Gui
    Plugins -. extend_target .-> Launcher

    SCP03 --> Backend["card backend<br/>--card-backend reader|sim"]
    SCP80 --> Backend
    Live --> Backend
    OtaLocal --> Backend
    Local --> Backend
    EimLocal --> Backend

    Backend --> Locks["reader locks<br/>one per reader, across processes"]
    Locks --> Card["PC/SC reader<br/>UICC / eUICC"]
    Backend --> RemoteCard["Card Bridge / Remote Lab<br/>remote reader"]
    CardBridge --> Card
    Backend --> Sim["SIMCARD<br/>in-process simulator"]

    Hil --> Card
    Hil --> Modem["host modem<br/>SIMtrace2 / AT+CSIM"]

    Live --> Network["ES9+ / SM-DP+ endpoints"]
    OtaLocal --> RasClient["SCP81 card agent<br/>(PSK TLS, Remote Administration Server)"]
    EimLocal --> LocalServices["Localized eIM / SM-DP+ endpoints"]

    Sim --> YggdraCore["Tools.YggdraCore<br/>AUSF / AAnF / Open5GS bridge"]
    YggdraCore --> Open5gs["BYO Open5GS<br/>(optional)"]

    ProfileTool --> Files["Profile / JSON / DER files"]
    Suci --> Files
    EimLocal --> Files

    Gui --> SCP03
    Gui --> Live
    Gui --> Local
    Gui --> ProfileTool
    Gui --> Sim
    Gui --> Hil
    Gui --> OtaLocal
    Gui --> EimLocal
```

The plugins box is optional operator code behind `YGGDRASIM_ALLOW_PLUGINS`: a
capability's `extend_target` adds GUI actions or a plugin console, shell verbs,
launcher entries and MCP tools. A card call from the GUI claims its reader
(`reader_claims`), and every local PC/SC reader is held across processes by
`reader_locks`.

## 3. Repository structure

```mermaid
flowchart TB
    subgraph EntryPoints["Entry points"]
        Main["main/"]
        Registry["yggdrasim_common/registry.py"]
    end

    subgraph OperatorModules["Operator modules"]
        SCP03["SCP03/"]
        SCP80["SCP80/"]
        SCP11["SCP11/"]
        SIMCARD["SIMCARD/"]
        Tools["Tools/<br/>(HilBridge, CardBridge, CardClone, ApduFuzz, ApduDissector, Asn1TlvDecode,<br/>EumDiag, ProfilePackage, SuciTool, YggdraCore, YggdraMCP)"]
        GuiServer["yggdrasim_common/gui_server/"]
    end

    subgraph SharedRuntime["Shared runtime"]
        Inventory["yggdrasim_common/device_inventory.py"]
        Crypto["yggdrasim_common/inventory_crypto.py"]
        RuntimePaths["yggdrasim_common/runtime_paths.py"]
        PluginRuntime["yggdrasim_common/plugin_runtime.py"]
        CardBackend["yggdrasim_common/card_backend.py"]
        ApduRecorder["yggdrasim_common/apdu_recorder.py"]
        ReaderLocks["yggdrasim_common/reader_locks.py"]
        RemoteLab["yggdrasim_common/remote_lab/"]
        Plugins["plugins/"]
        StateDir["state/"]
        PySim["pysim/ (optional dev checkout)"]
        Tests["tests/"]
    end

    Main --> SCP03
    Main --> SCP80
    Main --> SCP11
    Main --> SIMCARD
    Main --> Tools
    Main --> GuiServer
    Registry --> SCP03
    Registry --> SCP80
    Registry --> SCP11
    Registry --> Tools
    Registry --> GuiServer

    SCP03 --> CardBackend
    SCP80 --> CardBackend
    SCP11 --> CardBackend
    CardBackend --> SIMCARD
    SCP03 --> Inventory
    SCP80 --> Inventory
    SCP11 --> Inventory
    Inventory --> Crypto
    SCP11 --> PluginRuntime
    SIMCARD --> PluginRuntime
    PluginRuntime --> Plugins
    PluginRuntime --> RuntimePaths
    Crypto --> StateDir
    CardBackend --> ApduRecorder
    CardBackend --> RemoteLab
    SCP11 --> ReaderLocks
    GuiServer --> ReaderLocks
    GuiServer --> ApduRecorder
    SCP03 --> PySim
    SCP11 --> PySim
    Tools --> PySim
    Tests --> SCP03
    Tests --> SCP80
    Tests --> SCP11
    Tests --> SIMCARD
    Tests --> Tools
    Tests --> GuiServer
```

## 4. Interdependency matrix

The table below shows the operational dependency shape of each major subsystem.

| Subsystem | Launcher | PC/SC | Network | `pysim/` | Shared inventory | Optional crypto envelope | Notes |
|-----------|----------|-------|---------|----------|------------------|--------------------------|-------|
| `SCP03` | Primary | Primary | No | Optional | Primary | Primary | GlobalPlatform admin shell and filesystem tools |
| `SCP80` | Primary | Optional | Optional | No | Primary | Primary | OTA builder / send / decode shell |
| `SCP80.ota_local` | Primary | Primary | Optional | No | No | No | Local OTA platform: SCP80 and SCP81 operation queues per card, PoRs, counters shared with the SCP80 shell, SCP81 Remote Administration Server |
| `SCP11.live` | Primary | Primary | Primary | Primary | Primary | Primary | eSIM management relay shell; LPAd / eIM endpoint control |
| `SCP11.relay` | Optional | Optional | Primary | Primary | Optional | Optional | Compatibility namespace |
| `SCP11.local_access` | Primary | Primary | No | Primary | Primary | Primary | Direct `ISD-R` local flow |
| `SCP11.eim_local` | Primary | Primary | Primary | Primary | Primary | Primary | eIM-local package authoring, hotfolders, response logging, and handover shell |
| `SIMCARD` | Backend | No | No | No | Primary | Primary | In-process simulated UICC / eUICC; selected via `--card-backend sim` for SCP03 / SCP80 / SCP11.local_access |
| `Tools.HilBridge` | Primary (Linux) | Primary | Optional | No | No | No | SIMtrace2 bridge (`pyudev`, `osmo-remsim-client-st2`); RSPRO 9997, GSMTAP 4729, AT+CSIM transcoder |
| `Tools.ProfilePackage` | Primary | No | No | Primary | No | No | SAIP tooling and transcode UI |
| `Tools.SuciTool` | Primary | No | No | No | No | No | File and stdin helper shell built around the external `suci-keytool` tool |
| `Tools.ApduFuzz` | Primary | Primary | No | No | No | No | Opt-in eUICC APDU mutation fuzzer with hard `--i-mean-it` + allow-list gates |
| `Tools.EumDiag` | Primary | No | No | No | No | No | EUM / SM-DP+ session-key injection + Wireshark/tshark Lua dissector for BF36 BPPs |
| `Tools.YggdraCore` | Library | No | Optional | No | No | No | In-process AUSF / AAnF stubs + BYO-Open5GS bridge; opt-in FastAPI loopback (`YGGDRASIM_5GCORE_MODE=stub`) |
| `Tools.CardBridge` | Primary | Primary | Primary | No | No | No | Loopback PC/SC-to-HTTP APDU bridge for remote-card work; the Remote Lab agent serves rigs the same way |
| `Tools.YggdraMCP` | Optional | Gated | No | Optional | No | No | MCP server: decoders, lint, spec lookups; card and write tools behind `YGGDRASIM_MCP_ALLOW_CARD` / `YGGDRASIM_MCP_ACCESS` |
| `yggdrasim_common.gui_server` | Optional | No | Primary | No | Primary | Primary | Universal GUI Command Center (`--gui` desktop / `--web-server` remote-lab); requires the `gui` or `gui-server` extra |

## 5. Complete dependency graph

```mermaid
flowchart LR
    Main["main/main.py"] --> SCP03["SCP03"]
    Main --> SCP80["SCP80"]
    Main --> Live["SCP11.live"]
    Main --> Relay["SCP11.relay"]
    Main --> Local["SCP11.local_access"]
    Main --> EimLocal["SCP11.eim_local"]
    Main --> Profile["Tools.ProfilePackage"]
    Main --> Suci["Tools.SuciTool"]

    Registry["yggdrasim_common/registry.py"] --> SCP03
    Registry --> SCP80
    Registry --> Live
    Registry --> OtaLocal["SCP80.ota_local"]
    Registry --> Relay
    Registry --> Local
    Registry --> EimLocal
    Registry --> Profile
    Registry --> Suci

    SCP80 -. optional decode helpers .-> SCP03
    OtaLocal --> SCP80

    Live --> Shared["SCP11/shared"]
    Relay --> Shared
    Local --> Shared
    EimLocal --> Shared

    SCP03 --> Inventory["yggdrasim_common/device_inventory.py"]
    SCP80 --> Inventory
    Live --> Inventory
    Local --> Inventory
    EimLocal --> Inventory

    Inventory --> Crypto["yggdrasim_common/inventory_crypto.py"]
    Crypto --> Gpg["gpg binary / agent<br/>optional"]

    Live --> PluginRuntime["yggdrasim_common/plugin_runtime.py"]
    EimLocal --> PluginRuntime
    PluginRuntime --> Plugins["plugins/"]
    PluginRuntime --> RuntimePaths["yggdrasim_common/runtime_paths.py"]

    SCP03 --> PySim["pysim/"]
    Live --> PySim
    Local --> PySim
    EimLocal --> PySim
    Profile --> PySim
```

## 6. Entry points

Direct module entry points:

- `python -m SCP03`
- `python -m SCP80`
- `python -m SCP80.ota_local`
- `python -m SCP11`
- `python -m SCP11.live`
- `python -m SCP11.relay`
- `python -m SCP11.local_access`
- `python -m SCP11.eim_local`
- `python -m Tools.HilBridge.main`
- `python -m Tools.HilBridge.supervisor`
- `python -m Tools.ProfilePackage`
- `python -m Tools.SuciTool`
- `python -m Tools.CardBridge`
- `python -m Tools.YggdraMCP.server`

Every installed command and its module form are in the generated
`site-docs/reference/cli-matrix.md`.

`SIMCARD` and `Tools.YggdraCore` are library packages with no
`__main__`; they are reached through the launcher (`--card-backend
sim`), through the GUI Command Center, or imported directly from
operator scripts.

The menu launcher in `main/main.py` remains the umbrella entry point for
interactive use. The launcher's flag matrix now includes:

- `--card-backend {reader,sim}` plus the simulator personality flags
  (`--sim-isdr-config`, `--sim-quirks`, `--sim-eim-identity`,
  `--sim-euicc-store`, `--sim-profile-store`, `--sim-import-profile`,
  `--sim-import-enable`)
- `--open-pcap <path>` and `--keybag <path>` for offline HIL pcap
  review
- `--gui` and `--web-server` (with `--host`, `--port`, `--token-file`,
  `--tls-cert`, `--tls-key`, `--tls-self-signed`) for the optional
  Universal GUI Command Center
- `--doctor` and `--version` diagnostic shortcuts

## 7. Runtime state and secret flow

Mutable runtime state is now centralized where card identity or module identity
is the correct key.

Primary runtime state:

- `state/device_inventory.sqlite3`
- `state/inventory_crypto.json`

Legacy compatibility sources retained for import or fallback:

- `Workspace/SCP03/keys.ini`
- `SCP80/ota_config.ini`

```mermaid
flowchart LR
    Legacy["Legacy files<br/>Workspace/SCP03/keys.ini<br/>ota_config.ini"] --> Import["import / fallback loaders"]
    Import --> SQLite["state/device_inventory.sqlite3"]

    SCP03["SCP03"] --> SQLite
    SCP80["SCP80"] --> SQLite
    SCP11["SCP11 modules"] --> SQLite

    CryptoConfig["state/inventory_crypto.json"] --> InventoryLayer["yggdrasim_common/device_inventory.py"]
    InventoryLayer --> SQLite
    InventoryLayer --> Envelope["encrypted JSON envelope<br/>optional"]
    Envelope --> Gpg["gpg binary / agent"]
```

State model:

- per-card namespaces are keyed by `ICCID` or `EID`
- module-level mutable settings are stored separately from per-card inventory
- encrypted payloads are decrypted only when a module reads them back into the
  active command path
- source runs load optional plugins directly from the repository `plugins/`
  tree, while frozen builds load them from the writable runtime root

## 8. SCP03 architecture

`SCP03` is the local administration and filesystem environment.

```mermaid
flowchart LR
    Shell["interface/ shell + commands + wizards"] --> Logic["logic/ GP + FS + security controllers"]
    Logic --> Transport["transport/card.py"]
    Logic --> Session["crypto/ SCP03 or SCP02 session helpers"]
    Logic --> Core["core/ decoders + CAP + TLV utilities"]
    Logic --> Inventory["shared SQLite inventory"]
    Transport --> Card["PC/SC card transport"]
```

Responsibilities:

- secure-channel establishment and card session handling
- GlobalPlatform registry and lifecycle work
- ETSI / 3GPP filesystem navigation
- export and report generation
- module-level and per-card state persistence through the shared inventory

## 9. SCP80 architecture

`SCP80` is an OTA packet-building and transport shell.

```mermaid
flowchart LR
    Cli["cli.py / OtaShell"] --> Config["config.py / ConfigManager"]
    Cli --> Builder["builder.py / packet assembly"]
    Cli --> Transport["transport.py"]
    Config --> Inventory["shared SQLite inventory"]
    Builder -. optional decode maps .-> SCP03["SCP03 content decoder"]
    Transport --> CardOrSms["reader path or external transport"]
```

Responsibilities:

- manage OTA security parameters and packet layout
- bind mutable state to `ICCID`
- decode and inspect payload content
- optionally reuse SCP03 decode helpers for filesystem-aware output

## 10. SCP11 family architecture

The `SCP11` tree is split by operational flavor while still sharing a common
helper layer.

```mermaid
flowchart TB
    subgraph RelayFlavours["Relay flavours"]
        Live["live"]
        Test["test"]
        Relay["relay"]
    end

    subgraph LocalFlavours["Local flavours"]
        Local["local_access"]
        EimLocal["eim_local"]
    end

    subgraph SharedLayer["Shared SCP11 layer"]
        Shared["shared/"]
        ASN1["ASN.1 registries"]
        Payloads["payload builders"]
        Crypto["crypto helpers"]
        Transport["PC/SC / relay transport helpers"]
    end

    RelayFlavours --> Shared
    LocalFlavours --> Shared
    Shared --> ASN1
    Shared --> Payloads
    Shared --> Crypto
    Shared --> Transport
```

Relay surfaces:

- `SCP11.live` is the eSIM management relay shell.
- `SCP11.test` is an import compatibility namespace, not a launcher surface.
- `SCP11.relay` is mainly a compatibility namespace.

Local flavors:

- `SCP11.local_access` performs direct local `ISD-R` flows such as
  `DISCOVER`, metadata operations, and `LOAD-PROFILE`.
- `SCP11.eim_local` layers eIM package authoring, hotfolder execution,
  response logging, handover orchestration, and local eIM command helpers on
  top of the local SCP11 stack.

Shared state in SCP11:

- relay shells persist per-card settings by `EID`
- local access persists selected certificate, profile, and metadata state by
  `EID`
- eIM local persists eIM identity counters and runtime markers in the shared
  inventory and keeps response evidence in SQLite and JSONL logs
- the Local eIM endpoint identity in `Workspace/LocalEIM/eim_identity.json` is
  intentionally separate from the simulated card's default BF55 identity in
  `Workspace/SIMCARD/eim_identity.json`
- full card-side eIM layouts can still override the seeded BF55 default through
  `Workspace/SIMCARD/isdr_config.json` with explicit `eim_entries`

Optional plugin extension path:

```mermaid
flowchart LR
    Live["SCP11.live"] --> PluginRuntime["yggdrasim_common/plugin_runtime.py"]
    EimLocal["SCP11.eim_local"] --> PluginRuntime
    PluginRuntime --> Plugins["plugins/"]
```

Plugin notes:

- `yggdrasim_common/plugin_runtime.py` scans `plugins/` from the active runtime root
- shipped source code does not assume a plugin capability is present
- eIM-local standalone exports stay separate from the plugin runtime so they
  can be moved into external Python environments when needed
- seeded fake-eIM peer-provisioning artifacts live under
  `Workspace/LocalEIM/eim_packages/` and remain file-based rather than plugin-owned
- the wrapper-level simulator override surface owns card-side defaults such as
  `Workspace/SIMCARD/eim_identity.json`, rather than reusing the Local eIM
  identity file directly

## 11. SIMCARD simulator architecture

`SIMCARD/` is the in-process simulated UICC / eUICC backend selected
through `--card-backend sim` (or the `YGGDRASIM_CARD_BACKEND` env
flag). Card-facing modules (`SCP03`, `SCP80`,
`SCP11.local_access`, the GUI Command Center) talk to it via the
shared `yggdrasim_common.card_backend` factory, which returns a real
`pyscard` connection in `reader` mode and a
`SimulatedCardConnection` driving
`SIMCARD.engine.SimulatedSimCardEngine` in `sim` mode. The same APDU recorder feeds either path so the GUI
APDU dock is backend-agnostic.

```mermaid
flowchart LR
    Module["card-facing module<br/>(SCP03 / SCP80 / SCP11.local_access)"] --> Factory["yggdrasim_common/card_backend.py<br/>create_card_connection"]
    Factory --> Reader["pyscard<br/>PC/SC reader"]
    Factory --> SimCon["SIMCARD.connection.<br/>SimulatedCardConnection"]
    SimCon --> Engine["SIMCARD.engine.<br/>SimulatedSimCardEngine"]
    Engine --> EtsiFs["etsi_fs.py<br/>TS 102 221 file system"]
    Engine --> Naa["naa.py<br/>USIM / ISIM"]
    Engine --> Auth["auth.py<br/>Milenage / TUAK / EAP-AKA'"]
    Engine --> Identity["identity.py<br/>GET IDENTITY"]
    Engine --> Suci["suci.py<br/>SUCI Profile A/B"]
    Engine --> Aka5g["aka_5g.py + akma.py<br/>5G KDFs"]
    Engine --> Toolkit["toolkit.py<br/>TS 102 223 CAT + BIP"]
    Engine --> Gp["gp.py<br/>GlobalPlatform v2.3.1"]
    Engine --> Scp03["scp03.py<br/>SCP03 secure channel"]
    Engine --> Scp80["scp80.py<br/>SCP80 OTA"]
    Engine --> Sgp["sgp.py<br/>SGP.22 / SGP.32 ES10"]
    Engine --> EuiccStore["euicc_store.py<br/>per-EID store"]
    Engine --> ProfileStore["profile_store.py<br/>per-card profiles"]
    Engine --> Quirks["quirks.py<br/>operator overrides"]
```

Persistence:

- `Workspace/SIMCARD/eim_identity.json` seeds the simulator's default
  BF55 eIM identity. The launcher flag `--sim-eim-identity` and the
  GUI Command Center settings dialog can override it at runtime
  without rewriting the file.
- `Workspace/SIMCARD/isdr_config.json` seeds the full ISD-R / eUICC
  personality (EID, EUM identity, supported PKID set, AKMA flag,
  optional `eim_entries` list).
- `Workspace/SIMCARD/sim_quirks.py` is an optional Python override
  module loaded through `quirks.py:load_quirk_registry`. It is
  `exec`'d, so the trust model is "operator owns the file"; treat it
  the same as a per-host config script.
- `Workspace/SIMCARD/profile_store/` holds per-card profile artifacts
  imported via `--sim-import-profile` or the SAIP tooling. A store the
  card has written carries a `store.json` marker, so a card whose
  every Profile was deleted (or memory-reset) stays empty after a
  restart; removing the store directory brings the built-in Profiles
  back.
- `Workspace/SIMCARD/euicc_store/` holds per-EID eUICC state so the
  simulator survives launcher restarts cleanly.

Private cards:

- `SIMCARD/persona.py` builds a card that belongs to its caller rather
  than the process. `PersonaCard(source, work_directory)` copies a
  persona directory (`isdr_config.json`, `eim_identity.json`,
  `euicc_store/`), bakes it once (the first build mints what the store
  lacks and writes it back), and every `reset()` rebuilds the card from
  that baked copy. A rebuild fails closed unless the EID, EUICCInfo1 and
  EUICCInfo2, the profile list, the eIM configuration and the
  certificates come back byte for byte. `connection()` returns a
  pyscard-style facade with its own lock, so a validation reservation
  of the shared card does not reach it.
- The engine behind it is `SimulatedSimCardEngine(..., private=True)`:
  no plugin extends its toolkit, and its behaviour profile is bound to
  it directly instead of following the process-wide live profile. The
  shared card stays the only engine `create_card_connection` returns.
- `engine.add_apdu_observer(callback)` reports every APDU the card
  answers together with the final result, and
  `engine.sgp.register_extension(extension)` lets the owner of a card
  answer or replace a reassembled STORE DATA command
  (`before_store_data` / `after_store_data`). Neither is attached to
  any card unless its owner registers it.
- `conformance_strict` (in `isdr_config.json` or the eUICC store) makes
  the card require the keyUsage and role OID of an RSP Server
  certificate, makes ES10b.AddInitialEim follow SGP.32 v1.2 §5.9.4
  without the simulator's upsert convenience, and makes the `enable`
  PSMO answer an already Enabled Profile with
  profileNotInDisabledState(2) instead of ok(0).
- In both modes the card verifies an RSP Server certificate chain, each
  certificate in `otherCertsInChain` included, up to an eSIM CA RootCA
  whose key it holds (its own CI and those listed in
  `ci_certificates_der_hex`). A certificate that names a CI the card
  holds without that CI's signature is invalidCertificate(1); a chain
  to a CI without a held key, or a certificate without an
  authorityKeyIdentifier, is ciPKUnknown(7). A configured CI PKID
  without a held key is still listed in EUICCInfo1 and EUICCInfo2, and
  a chain to it answers ciPKUnknown(7).
- In LoadBoundProfilePackage the card refuses a Profile Package that is
  not a run of TLVs from one ProfileHeader to one PE-End (SAIP V3.4.1
  §8.2, §8.10) with installFailedDueToPEProcessingError(12) and the
  interpreter's invalid-request-format(5) in ppiResponse, and a section
  member that runs past the length its section header declared with
  bspStructureError(7). Each RSP Session starts from a random
  euiccChallenge.

## 12. HIL bridge architecture

`Tools/HilBridge/` lives only on Linux flavors that ship `pyudev` and
`osmo-remsim-client-st2`. The bridge takes exclusive ownership of
the PC/SC reader and exposes:

- a `RSPRO` server on `127.0.0.1:9997` for the SIMtrace2 client
- a brokered side channel (`apdu_relay.py`) so YggdraSIM-side modules
  can still send APDUs to the same physical card while the modem
  drives it
- a GSMTAP mirror on UDP 4729 for live Wireshark capture
- an offline `tshark -r` pipeline for saved `.pcap` / `.pcapng`
  review (`--open-pcap <path>` from the launcher)
- a SCP keybag replay engine (`scp_replay.py`) that consumes the
  JSONs exported by `EXPORT-KEYBAG` to overlay plaintext APDUs onto
  encrypted SCP03 / SCP11c traces
- a modem cold-boot path through `at_simlink.py` that turns
  `AT+CSIM=...` / `AT+CRSM=...` request lines into raw ISO 7816
  APDUs and back, suitable for any serial / TCP loopback to a host
  modem (3GPP TS 27.007 §8.17 / §8.18)
- a `supervisor.py` health-checker / restarter, suitable for
  `systemd --user` deployment (see `guides/systemd/`)

## 13. YggdraCore 5G core stub architecture

`Tools/YggdraCore/` is a library-only package that wraps the SIMCARD
5G AKA / AKMA primitives so an operator can drive a complete
`Nausf_UEAuthentication_Authenticate` round trip without standing up
Open5GS. It is opt-in: nothing in the default install path imports
FastAPI, uvicorn, or pymongo until the operator explicitly turns the
HTTP loopback or the Open5GS bridge on.

```mermaid
flowchart LR
    Subscriber["SubscriptionStore<br/>(SUPI, K, OPc, AMF, SQN, MCC/MNC, RID)"] --> Ausf["AusfStub<br/>start_ue_authentication / confirm_5g_aka"]
    Ausf --> Aka5g["SIMCARD.aka_5g<br/>derive_res_star / derive_k_ausf / derive_k_seaf"]
    Ausf --> Akma["SIMCARD.akma<br/>derive_k_akma / derive_a_tid / format_a_kid"]
    Ausf --> Aanf["AAnFStub<br/>register / application_key_get"]
    Ausf --> Http["http_app.py<br/>FastAPI loopback (opt-in)"]
    Subscriber --> Bridge["open5gs_bridge.py<br/>BYO Open5GS provisioning"]
    Bridge --> Mongo["MongoDB<br/>open5gs.subscribers"]
```

Safety gates:

- `YGGDRASIM_5GCORE_MODE=stub` must be set before `http_app.py` will
  bind a socket. Anything else is a no-op with a friendly stderr
  message.
- `http_app.py` rejects non-loopback bind addresses unless
  `YGGDRASIM_5GCORE_ALLOW_NONLOOPBACK=1` is set, so a typo can never
  surface a stub AUSF on a public NIC.
- `open5gs_bridge.py` is a no-op on hosts without an `open5gs-*`
  binary on `$PATH`. Every YggdraSIM-provisioned subscriber doc
  carries a `_yggdrasim_provisioned` marker so a later
  `purge_yggdrasim` removes only its own entries.

## 14. Universal GUI architecture

`yggdrasim_common/gui_server/` is the optional Universal GUI
Command Center. It is installed via the `gui` or `gui-server` extra
and never imported until the operator passes `--gui` or
`--web-server`.

```mermaid
flowchart LR
    Cli["main.main --gui | --web-server"] --> AppFactory["gui_server/app.py<br/>create_app / run_desktop / run_web_server"]
    AppFactory --> Routes["gui_server/routes/*"]
    Routes --> Actions["gui_server/actions/*<br/>typed action registry"]
    Actions --> SCP03["SCP03.logic.*"]
    Actions --> Live["SCP11.live.*"]
    Actions --> Local["SCP11.local_access.*"]
    Actions --> Profile["Tools.ProfilePackage.*"]
    Actions --> Sim["SIMCARD.*"]
    Actions --> Hil["Tools.HilBridge.*"]
    AppFactory --> Sessions["gui_server/sessions.py<br/>SessionManager"]
    AppFactory --> Recorder["yggdrasim_common.apdu_recorder<br/>get_recorder()"]
    Sessions --> Recorder
    AppFactory --> Auth["gui_server/auth.py<br/>FailureRateLimiter"]
```

Properties:

- the action registry is typed: every action declares its inputs,
  output renderer, and confirmation policy so the SPA auto-builds the
  form
- the bottom-dock APDU tab subscribes to the process-wide recorder
  via WebSocket, so any module that goes through
  `card_backend.create_card_connection` shows up live
- `--web-server` requires a bearer token (`--token-file`) and supports
  BYO TLS (`--tls-cert` / `--tls-key`) or generated self-signed
  (`--tls-self-signed`, persisted under `state/gui_tls/`)
- xterm.js per-tab PTY bridges back the C-6 sub-shell handoffs so an
  operator can drop into `STK-SHELL` or `python -m SCP80` without
  leaving the browser

## 15. Profile package tooling architecture

`Tools/ProfilePackage` is a file-oriented tooling surface rather than a card
session shell.

```mermaid
flowchart LR
    Shell["shell.py"] --> Bridge["saip_tool.py"]
    Shell --> Lint["lint_engine.py"]
    Shell --> Codec["saip_json_codec.py"]
    Shell --> Tui["saip_transcode_tui.py"]
    Tui --> PeEditors["saip_pe_editors/"]
    Tui --> Edit["saip_decoded_edit.py"]
    Bridge --> PySim["pysim/"]
    Lint --> PySim
    Codec --> PySim
    Tui --> Bridge
```

Responsibilities:

- SAIP shell and subprocess bridge
- profile linting
- JSON↔DER transcode
- configurable transcode output directory persisted in workspace config
- transcode sidecar persistence as `*.transcode.json`, `*.transcode.der`, and
  `*.transcode.txt`
- transcode UI clipboard integration plus persisted pane-layout preferences
- uncapped inspector/decode reporting in the transcode UI panes
- structured Profile Element editors (`saip_pe_editors/`) wired into the
  decoded slot of the transcode TUI

### 15.1 Structured PE editor surface

The transcode TUI no longer surfaces decoded payloads only as JSON. Each pane
slot can be flipped between four modes:

- `asn1` -- the existing JSON-tagged decode stream backed by `saip_decoded_edit`
- `pe_editor` -- a structured form for the currently selected Profile Element
- `filesystem` -- an MF/DF/EF tree reconstructed from PE-DF, PE-MF, PE-USIM,
  PE-ISIM, PE-CSIM, PE-Telecom, PE-PhoneBook and PE-GenericFileManagement
- `applications` -- an ISD + applications tree derived from PE-SecurityDomain
  and PE-Application

Editor classes live in `Tools/ProfilePackage/saip_pe_editors/` and are
selected through `PE_EDITOR_REGISTRY` / `lookup_pe_editor`:

- `_base.BasePeEditor` -- abstract Textual `Vertical` host that owns the
  `PeHeaderForm` (mandated/identification round-trip), guards initial paint
  with a deferred `_suppress_emit` window, and emits
  `BasePeEditor.Changed` once an operator commits a change
- `_header.PeHeaderForm` -- reusable header form bound to every PE root
- `_pin.PinCodesEditor` / `PukCodesEditor` -- per-row PIN / PUK forms
- `_aka.AkaParameterEditor` -- algorithm picker, key material, SQN options
- `_naa.NaaPeEditor` / `TelecomPeEditor` -- header + template ID dropdown
  + EF presence toggles for USIM / OPT-USIM / ISIM / OPT-ISIM / CSIM /
  OPT-CSIM / Telecom
- `_security_domain.SecurityDomainEditor` -- instance parameters, key list
  rows, and personalisation blob list
- `_filesystem.FileSystemView` / `_applications.ApplicationsView` -- read-only
  navigation views that emit `FileSelected` / `ApplicationSelected` so the
  JSON outline can jump to the matching PE

Round-trip flow when an operator edits a PE:

1. Editor widget collects its form into a JSON-tagged PE dict.
2. `BasePeEditor.Changed` propagates to `saip_transcode_tui` which calls
   `_apply_document_edit` with the new PE value.
3. `saip_decoded_edit.encode_decoded_payload_change` writes the update back
   into the JSON document and re-renders the JSON / DER previews.

Adding a new structured editor:

1. Subclass `BasePeEditor` and implement `compose`, `_refresh_widgets`, and
   the collect-and-emit path.
2. Register the class in `PE_EDITOR_REGISTRY` (or call
   `register_pe_editor`) keyed by the PE section type -- duplicates such as
   `pinCodes_2` are resolved through `base_pe_type_for_section_key`.
3. Add a unit test under `tests/test_saip_pe_editors.py`. Use
   `_drive_with_callback` so assertions run while the editor is mounted --
   queries against widget DOM state must execute inside the active pilot.

## 16. Dependencies

High-signal Python dependencies:

- `pyscard` for PC/SC reader access
- `cryptography` and `pycryptodome` for certificate and key handling
- `asn1crypto` and `asn1tools` for ASN.1 and schema work
- `textual` for the SAIP transcode TUI
- `pySim` as an upstream Python dependency. The recommended install path
  is the `[saip]` extra (`pip install 'yggdrasim[saip]'`), which pulls
  upstream pySim directly from its GitHub mirror and unlocks the SAIP
  ASN.1 compile path, the SAIP transcode TUI, and the SCP11-local /
  eIM-local flows. An **optional** developer checkout at `pysim/`
  (gitignored; `git clone https://github.com/osmocom/pysim.git pysim`)
  takes priority over the installed wheel and is only needed when you
  want to pin against an unreleased upstream branch.

Non-Python operational dependencies:

- PC/SC daemon and reader drivers
- certificate material under module trees
- network access for relay and eIM endpoint workflows
- `gpg` only when encrypted inventory storage is enabled

## 17. Tests and maintenance

Documentation and architecture changes should stay aligned with:

- `../README.md`
- `CAPABILITIES.md`
- `BUILD_AND_PACKAGING.md`
- `CLI_AND_PIPING_GUIDE.md`
- `DIAGNOSTICS_TOOLBOX.md`
- `HIL_BRIDGE_GUIDE.md`
- `PROFILE_LIFECYCLE_CLI_CHEATSHEET.md`
- `SIMTRACE2_CARDEM_GUIDE.md`
- `TEMPLATE_AND_TOKENS.md`
- `../NOTICE`
- `../pyproject.toml`
- `../requirements.txt`
- `../yggdrasim_common/registry.py`
- `../SCP11/README.md`
- `../SCP11/live/README.md`
- `../SCP11/test/README.md`
- `../SCP11/local_access/README.md`
- `../SCP11/eim_local/README.md`
- `../SCP11/eim_local/GUIDE.md`
- `../SCP11/relay/README.md`
- `../SCP11/shared/README.md`
- `../SIMCARD/`
- `../Tools/HilBridge/`
- `../Tools/YggdraCore/`
- `../yggdrasim_common/gui_server/`
- `../plugins/README.md`

When a new cross-module dependency is added, update both:

- the interdependency matrix
- the complete dependency graph
