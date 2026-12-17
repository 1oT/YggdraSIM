---
title: Download a Profile to UrdOS
tags:
  - urdos
  - how-to
  - scp11
  - local-access
---
<!--
SPDX-License-Identifier: GPL-3.0-or-later
Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# Download a Profile to UrdOS

## Goal

Load a GSMA test profile onto the UrdOS eUICC with YggdraSIM's Local SM-DP+
shell, then list, enable, disable and delete it with the eSIM Management
console. This is the flow of
[Download a Profile (Local Access)](../how-to/download-a-profile-local.md)
and [Enable, Disable, Delete a Profile](../how-to/enable-disable-delete-profile.md),
with UrdOS as the card.

## Prerequisites

- a UrdOS eUICC running: a flash file with the test identity, behind the
  virtual reader ([Virtual Reader](virtual-reader.md)). Its EID begins
  `89049032`.
- the SGP.26 test certificates and the Local SM-DP+ folders in YggdraSIM's
  runtime root (`Workspace/SCP11/SGP.26_test_Certs`, `Workspace/LocalSMDPP`),
  as for any card; see [Runtime Root](../reference/runtime-root.md)
- a GSMA TS.48 generic test profile package
- `tests/saip_edit.py` from the UrdOS tree, and a working folder outside
  both trees, `$LAB` below

## Edit the package first

The card installs a package only if it can carry every element of it exactly,
and UrdOS has no CSIM (CDMA is outside the card). Take the CSIM out of a copy
of the package, outside the UrdOS tree:

```bash
python3 tests/saip_edit.py "<TS.48 package>.der" "$LAB/ts48.der" --without-csim
```

`saip_edit.py` lists its other edits in its own help. What the card refuses in
a package, and why, is on UrdOS's [Limitations][urdos-limitations] pages.

!!! info "Test profiles only"
    The edit changes what a test profile claims. Never edit a live profile
    this way; no live profile belongs on the card.

## Steps

1. Check that the shell sees the card, naming the reader:

    ```bash
    python -m SCP11.local_access --reader "Virtual PCD 00 00" \
      --cmd "DISCOVER; STATUS; CERTS; EXIT"
    ```

2. Load the profile:

    ```bash
    python -m SCP11.local_access --reader "Virtual PCD 00 00" \
      --cmd "LOAD-PROFILE $LAB/ts48.der; EXIT"
    ```

    The shell opens a local SCP11 session and drives `AuthenticateServer`,
    `PrepareDownload` and `LoadBoundProfilePackage`. The card installs the
    package with its own interpreter into a new profile beside the enabled
    one, and keeps the Profile Installation Result and a Notification.

3. List, enable and disable with the eSIM Management console. The TS.48
   profile's ICCID is `89000123456789012341`:

    ```bash
    python -m SCP11.live --reader "Virtual PCD 00 00" \
      --cmd "LIST; ENABLE-PROFILE 89000123456789012341; LIST; EXIT"
    ```

    `DISABLE-PROFILE` and `DELETE-PROFILE` take the same argument.

## What the card does

The sequences of the download and of profile management, with their commands
and status words, are UrdOS's [profile download][urdos-flow-download] and
[profile management][urdos-flow-management] flows. The card holds one RSP
session at a time, whether the terminal or its own IPAe opened it
([UD-05][urdos-ud05]); a second waits until the first ends. Its defaults (the
profile slots, what TERMINAL CAPABILITY switches on) are on
[the eUICC's defaults][urdos-euicc-defaults].

## Common failures

| Symptom | Likely cause |
| --- | --- |
| the card refuses the profile at install | an element the card does not carry is still in the package; read the Profile Installation Result's reason, then UrdOS's limitations |
| `AuthenticateServer` fails on the CI key | the card's identity trusts other CI certificates than the shell's SGP.26 set |
| `[STARTUP ERROR]` naming the reader | the virtual reader is not loaded, or its name differs; list the readers and use the exact name |
| a second copy of the profile is refused | two copies of one test profile share an ICCID; give the copy another one first |

## Related pages

- [Download a Profile (Local Access)](../how-to/download-a-profile-local.md)
- [SCP11 Local Access](../subsystems/scp11-local-access.md)
- [SCP11 eSIM Management Relay](../subsystems/scp11-live.md)
- [eIM Packages](eim-packages.md)

--8<-- "site-docs/_includes/urdos-links.md"
