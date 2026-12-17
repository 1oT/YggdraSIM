---
title: SGP.32 eIM Packages with UrdOS
tags:
  - urdos
  - how-to
  - sgp32
  - eim
---
<!--
SPDX-License-Identifier: GPL-3.0-or-later
Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# SGP.32 eIM Packages with UrdOS

## Goal

Make YggdraSIM's Local eIM the eIM of a UrdOS eUICC, queue eIM packages
(profile state changes, eIM configuration, data requests) and deliver them
through an IPAd: the eIM Local shell itself on the reader, or the eSIM
Management console with injection. The card checks each package's signature
and counter and answers with a signed result.

## Prerequisites

- a UrdOS eUICC behind the virtual reader, with the reader backend selected
  ([Virtual Reader](virtual-reader.md)). Load one test profile first
  ([Download a Profile](download-a-profile.md)) to have something to enable
  and disable.
- a runtime root for the Local eIM's store. A scratch
  `YGGDRASIM_RUNTIME_ROOT` keeps the lab's eIM apart from other work.

The verbs and their options are in the
[eIM Local guide](../sources/SCP11/eim_local/GUIDE.md); this page gives the
order and what is particular to UrdOS.

## Steps

1. Open the eIM Local shell on the card's reader, by name, and
   create the Local eIM's identity:

    ```text
    python -m SCP11.eim_local --reader "Virtual PCD 00 00"
    [eSIM eIM] > IDENTITY NEW 1.3.6.1.4.1.32473.999.10.124 eim.yggdrasim.local
    [eSIM eIM] > SERVE start
    ```

    The Local eIM answers for one family of names only,
    `eim*.yggdrasim.local`; `.local` is not delegated in the public DNS.

2. Associate the card:

    ```text
    [eSIM eIM] > ASSOCIATE
    [eSIM eIM] > EUICC READ
    ```

    `ASSOCIATE` resets the card's eIM configuration and stores the Local eIM
    with AddInitialEim. It echoes the EID of the card it found and asks for
    confirmation: compare it with the UrdOS card's (it begins `89049032`)
    before you confirm.

3. Queue an operation. With the EID given, `QUEUE` needs no card:

    ```text
    [eSIM eIM] > QUEUE LIST-PROFILES <eid> --plan
    [eSIM eIM] > QUEUE LIST-PROFILES <eid>
    [eSIM eIM] > QUEUE ENABLE <eid> <iccid>
    ```

4. Deliver it, by one of two routes.

    - **The eIM Local shell as IPAd**, on the reader it already names:

        ```text
        [eSIM eIM] > DELIVER
        [eSIM eIM] > OPS
        ```

    - **Injection to the console as IPAd.** In a second terminal, the console
      holds the card and listens (it prints the EID and the `INJECT` line to
      use):

        ```bash
        python -m SCP11.live --reader "Virtual PCD 00 00" \
          --cmd "EIM-LISTEN port=8746 idle=600"
        ```

        Then in the eIM Local shell:

        ```text
        [eSIM eIM] > INJECT <eid> target=http://127.0.0.1:8746 --once
        ```

        `EIM-LISTEN` holds the reader while it runs: another YggdraSIM process
        that asks for the reader, `DELIVER` among them, is told it is busy.

    An operation that injection cannot carry (a device-side function, a
    download trigger) stays queued for another route and the queue goes on.

## UrdOS's own operations

UrdOS carries the IPAe's settings and the by-hand Fallback and Profile
Rollback as alternatives of SGP.32's eUICC Package under PRIVATE-class tags,
signed and counted as every package is. The Local eIM builds them as queue
operations:

| Operation | What it asks |
| --- | --- |
| `IPAE-READ-SETTINGS` | read the IPAe's settings |
| `IPAE-SET-SETTINGS` | set them |
| `IPAE-FALLBACK` | start the Fallback Mechanism |
| `IPAE-ROLLBACK` | start the Profile Rollback |

Their ASN.1, preconditions, results and test vectors are UrdOS's
[eIM integration][urdos-eim-integration] section and register page
[UX-20][urdos-ux20].

## What the card does

The package functions, their order and their signed results are UrdOS's
[profile management and eUICC Packages][urdos-flow-management] flow. While a
terminal declares an IPAd in TERMINAL CAPABILITY, as YggdraSIM's shells do,
the card's IPAe stays inactive ([the eUICC's defaults][urdos-euicc-defaults]).

## Pitfalls

- The card takes a package only with a counter above its last one.
- After `ASSOCIATE HANDOVER` to another eIM the card refuses every package
  from this rig (euiccPackageErrorUnsigned) until `ASSOCIATE` puts the Local
  eIM back.
- A Set fallback attribute is refused for a profile whose metadata does not
  allow it. The Local SM-DP+ writes fallbackAllowed into a profile's metadata.
- The Local eIM signs every package correctly, with the right counter, unless
  an operation is queued with a fault. For a negative test, `QUEUE <operation>` with
  `--fault <name>` (`stale-counter`, `bad-signature` and others; `HELP QUEUE`
  lists them) makes that one package wrong.

## Related pages

- [SCP11 eIM Local](../subsystems/scp11-eim-local.md)
- [eIM Local guide](../sources/SCP11/eim_local/GUIDE.md)
- [SCP11 eSIM Management Relay](../subsystems/scp11-live.md)
- [RSP Architecture](../concepts/rsp-architecture.md)

--8<-- "site-docs/_includes/urdos-links.md"
