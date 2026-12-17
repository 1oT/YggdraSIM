---
title: Profile Package
tags:
  - subsystems
  - saip
  - profile-package
---
<!--
SPDX-License-Identifier: GPL-3.0-or-later
Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->


# Profile Package

`Tools/ProfilePackage/` is the SAIP profile-package workbench. Use it when
the task is package inspection, linting, JSON to DER transcode, or shell-driven
package manipulation before or after card-side workflows. It does not touch a
card directly; its output is what the card-facing shells consume.

!!! info "Underlying concept"
    Read [SAIP Profiles](../concepts/saip-profiles.md) first if terms like PE,
    UPP, BPP, or transcode sidecar are not already in context.

## When to use it

- confirming package structure before a `LOAD-PROFILE`
- running the lint engine with strict mode, metadata, or gate presets
- moving a profile between JSON and DER for review or for downstream tooling
- extracting applets (`CAP`, `IJC`) out of a profile
- splitting a profile into its PE segments
- removing a specific NAA for test fixtures
- driving the external `saip-tool` through a consistent shell
- interactive review through the split-pane transcode TUI

## Entry points

=== "Module"

    ```bash
    python -m Tools.ProfilePackage
    python -m Tools.ProfilePackage --cmd "USE <path>; INFO; EXIT"
    ```

=== "Console script"

    ```bash
    yggdrasim-profile-package
    ```

=== "From the launcher"

    `python main/main.py` and pick the Profile Package entry.

## Command surface

### Selection and configuration

| Verb | Purpose |
| --- | --- |
| `USE <path>` | select a source UPP/DER profile |
| `STATUS` | show active selection and paths |
| `PROFILE-DIR` | show or set the default profile directory |
| `TRANSCODE-DIR` | show or set the transcode output directory |
| `AUTOLINT [ON\|OFF]` | show or set (saved) whether `USE` prints a one-line lint summary; off by default |
| `TOOL` | override the external `saip-tool` command path |
| `PWD` | print working directory |

### Inspection and linting

| Verb | Purpose |
| --- | --- |
| `INFO` | high-level package information |
| `TREE` | PE-level tree view |
| `CHECK` | fast structural check |
| `LINT` | full lint with strict mode, metadata, and gate preset support |
| `TRIM` | report, or with `APPLY` drop, the `fillFileContent` bytes the fill pattern or template default already provides (TCA SAIP 8.3.3) |
| `DUMP` | structured dump in decoded or raw form |

### Transform and transcode

| Verb | Purpose |
| --- | --- |
| `ENCODE-JSON` | rebuild DER from tagged JSON |
| `SPLIT` | split a package into its PE segments |
| `EXTRACT-APPS` | extract applets as `CAP` or `IJC` |
| `REMOVE-NAA <USIM/ISIM/CSIM>` | remove a NAA from a profile |
| `RFM [<pe_index> MF \| <pe_index> ADF <USIM\|ISIM\|CSIM\|aid>] [ACCESS=<hex>] [ADMIN=<hex>] [OUTPUT=<file.der> \| IN-PLACE]` | list the PE-RFM elements with their default directory, or drop (`MF`) / install (`ADF`) the `adfRFMAccess` binding of one (TCA SAIP 8.8; ETSI TS 102 226 7.2 / 7.3); without `OUTPUT=` or `IN-PLACE` the change is only shown |
| `VARIABLES [SET \| CLEAR \| USE \| FILL \| GENERATE \| EXPORT \| EXPORT-LIST \| LISTS \| NORMALISE \| DEFINE ...]` | the one verb over the active template, inline typed placeholders or `{NAME}` tokens: the placeholders with the value each takes and its source; SET / CLEAR edit the typed values, USE binds a test-value list, FILL stores the lists' values, GENERATE (EXPORT is the same) writes the test profile with every placeholder replaced by its value (DER, or ASCII hex for a `.hex` target), EXPORT-LIST writes the values as a list, LISTS manages the lists, NORMALISE respells the placeholders in the typed form, DEFINE adds a placeholder to a test-value list with its value or declared alone |
| `RAW <subcommand>` | pass-through to the external backend tool |

### Transcode TUI

| Verb | Purpose |
| --- | --- |
| `TUI` | launch the split-pane transcode UI |

### Variable defs / token sidecars

| Verb | Purpose |
| --- | --- |
| `EXPORT-TOKENS <template.json> [<sidecar.json>]` | extract `__ygg_token_defs__` from a template into a standalone JSON sidecar |
| `APPLY-TOKENS <template.json> <sidecar.json> [<out.json>] [OVERWRITE]` | merge a sidecar back into a template |
| `EXPORT-TOKENS-CSV <template_or_sidecar.json> [<out.csv>]` | emit a `name,hex` personalisation CSV |
| `IMPORT-TOKENS-CSV <input.csv> [<out.tokens.json>]` | convert a personalisation-data CSV into one or more YggdraSIM sidecars (multi-block CSVs produce `<stem>_<n>.tokens.json` per block) |

The CSV format follows the TCA SAIP personalisation-data convention
used across the SAIP ecosystem: one variable per line, `name,hex`,
with optional `#`-prefix comment lines used to separate independent
personalisation-data sets when multiple profile packages share one CSV
file. The interop is symmetric -- exporting and re-importing produces
an identical sidecar payload modulo casing.

### Diff and simulator-pipeline

| Verb | Purpose |
| --- | --- |
| `DIFF <a> <b> [NO-VALUES]` | structural diff of two profile inputs (transcode JSON, simulator manifest, or DER) with ANSI colour |
| `DIFF-TUI <a> <b>` | side-by-side Textual diff UI |
| `WATCH-SIMCARD [STORE=...] [POLL=...] [MAX=...] [LAUNCHER="..."]` | start the polling watcher; launches a configurable command when SIMCARD writes a new ICCID to the profile store |

See [Diagnostics Toolbox](../how-to/diagnostics-toolbox.md) for the
full operator walk-through.

The TUI supports:

- live JSON editing with immediate DER re-encoding
- live decode view
- lint overlay, run when the profile opens and on every save (the F10 pane
  menu switches it, saved with the layout; Ctrl+L lints the buffer at any time)
- persistent pane-layout selection saved in workspace config
- OS clipboard copy and paste
- uncapped inspector and decode retention
- structured Profile Element editors, an MF/DF/EF file-system view, and an
  applications view (see [Structured PE editors](#structured-pe-editors)
  below)

### Structured PE editors

Each pane slot can be flipped between four modes; the active mode is shown
in the slot caption.

| Mode | What you see |
| --- | --- |
| `asn1` | the JSON-tagged decode stream, identical to the transcode JSON |
| `pe_editor` | a structured form for the PE selected in the JSON outline |
| `filesystem` | an MF / DF / EF tree reconstructed from the file-bearing PEs |
| `applications` | an ISD + applications tree from PE-SecurityDomain and PE-Application |

Editor coverage today:

- PE-PINCodes / PE-PUKCodes -- per-row key-reference, retry counters, hex
  PIN / PUK value, attributes, unblocking-PIN reference, with add / remove
- PE-AKAParameter / PE-AKAParameter2 -- algorithm picker (Milenage,
  TUAK, XOR, etc.), key, OPc, rotation / xoring constants, SQN options,
  delta, age limit, and a dynamic SQN-init list
- PE-USIM / PE-OPT-USIM / PE-ISIM / PE-OPT-ISIM / PE-CSIM / PE-OPT-CSIM /
  PE-Telecom -- header, template-ID dropdown of known OIDs, and EF presence
  toggles so operators can drop EFs from the PE
- PE-SecurityDomain -- instance parameters (load-package / class /
  instance AID, privileges, life-cycle state), dynamic key list (key data,
  key type, MAC length, key access, key identifier, usage qualifier,
  version number), and a personalisation-blob list
- everything else -- `GenericPeEditor` falls back to the shared
  `PeHeaderForm` so `mandated` and `identification` always round-trip

All edits are committed back through `saip_decoded_edit`, so the JSON and
DER previews refresh on every change.

The file-system view exposes FCP, decoded, data, and JSON panels for each
materialised EF. Record-fixed files derive row windows from the FCP record
layout and reconstructed EF image, so EF.ARR and similar EFs still show every
record slot when a backend response does not include per-record decode rows.
The applications view is a read-only navigation aid: selecting an application
jumps the JSON outline to the matching PE.

## Runtime dependencies

- Python runtime only
- the pinned pySim for the PE codecs, or an on-disk `pysim/` checkout of
  `https://github.com/hampushellsberg-dev/pysim.git` in the repo root that
  carries the same fixes (the gitignored directory is not shipped)
- optional external `saip-tool` binary for extended RAW operations
- the writable runtime root for `*.transcode.json`, `*.transcode.der`,
  `*.transcode.txt` sidecars

## State the shell writes

| Location | Contents |
| --- | --- |
| workspace config | persisted pane layout and default directories |
| transcode output dir | `*.transcode.json`, `*.transcode.der`, `*.transcode.txt` |

## Common recipes

### Quick lint

```bash
python -m Tools.ProfilePackage --cmd "USE profile.der; LINT --strict; EXIT"
```

### Transcode DER to JSON and back

```text
[ProfilePackage] > USE profile.der
[ProfilePackage] > TUI
```

Inside the TUI, edit the JSON side and let the DER side re-encode as you
type.

### Split and extract

```text
[ProfilePackage] > USE profile.der
[ProfilePackage] > SPLIT
[ProfilePackage] > EXTRACT-APPS --cap
```

### Pipeline a package through lint plus encode

```bash
python -m Tools.ProfilePackage --cmd "USE in.json; ENCODE-JSON --out out.der; LINT --strict --rule-gates; EXIT"
```

## Pitfalls

- Hex-encoded DER (`.txt` or `.hex`) is accepted, but the file must be pure
  hex without byte separators. The shell prints an explanatory error when
  something else is detected.
- Lint gate presets and explicit rule gates can conflict. The preset is
  applied first; rule gates then override.
- The external `saip-tool` binary is optional; missing it only affects the
  `RAW` verb, not the in-shell linter or transcode.

## Related pages

- [SAIP Profiles](../concepts/saip-profiles.md)
- [Inspect and Transcode SAIP](../how-to/inspect-and-transcode-saip.md)
- [SCP11 Local Access](scp11-local-access.md)
