---
title: UrdOS with YggdraSIM
description: How YggdraSIM's tools reach UrdOS, a SIM operating system in C, on the workstation and on a Raspberry Pi Pico 2, and the runbooks written as YggdraSIM's commands against it.
tags:
  - urdos
  - overview
---
<!--
SPDX-License-Identifier: GPL-3.0-or-later
Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# UrdOS with YggdraSIM

[UrdOS][urdos-site] is a SIM operating system written in C, documented in this
site's UrdOS tab. One core library runs in two places: on a workstation the
card is a process, `urdos-host`; on a Raspberry Pi Pico 2 it is the board's
firmware. Both answer the APDUs that YggdraSIM's tools send to any card, so the
tools these runbooks use work against UrdOS unchanged.

These pages are YggdraSIM's side: how YggdraSIM reaches the card, and each
runbook written as YggdraSIM's commands against it. What the card does, how it
is built and configured, and where it departs from a standard are UrdOS's own
pages, and these pages link there instead of repeating them.

## Three ways to reach the card

```mermaid
flowchart LR
    Shells["YggdraSIM shells,<br/>GUI, launcher"] --> Backend["card backend<br/>urdos (plugin)"]
    Backend -- "process mode" --> Host1["urdos-host --stdin"]
    Tools["any PC/SC tool,<br/>HIL bridge"] --> Reader["virtual reader<br/>Virtual PCD 00 00"]
    Reader --> Host2["urdos-host --vpcd"]
    Host2 -. "--link" .-> Board["Pico 2<br/>UrdOS firmware"]
```

| Route | What runs | When to use it |
| --- | --- | --- |
| [Card backend plugin](card-backend.md) | YggdraSIM starts `urdos-host` as its child and passes APDUs over a pipe; no PC/SC | daily work inside YggdraSIM: the backend is switched like `reader` and `sim` |
| [Virtual reader](virtual-reader.md) | `urdos-host --vpcd` is the card in the PC/SC reader `Virtual PCD 00 00` | tools that open a PC/SC reader by name: the HIL bridge, the eIM Local shell's card verbs, tools outside YggdraSIM |
| [Pico 2 over USB](pico2-usb-link.md) | `urdos-host --link` forwards the reader's commands to the card on the board | the same runbooks against the board |

## Runbooks

| Task | YggdraSIM tools | Page |
| --- | --- | --- |
| Load a profile and manage it (SGP.22) | Local SM-DP+ shell, eSIM Management console | [Download a Profile](download-a-profile.md) |
| eIM packages through an IPAd (SGP.32) | eIM Local shell, eSIM Management console | [eIM Packages](eim-packages.md) |
| Remote file management by SMS-PP | SCP80 OTA shell | [SCP80 OTA](scp80-ota.md) |
| Administration of a security domain | SCP03 admin shell | [SCP03 Administration](scp03-administration.md) |
| A modem in front of the card | HIL supervisor and bridge | [HIL Bridge to a Modem](hil-bridge-modem.md) |
| The card on the board | every tool above, through `urdos-host --link` | [Pico 2 over the USB Link](pico2-usb-link.md) |

The runbooks describe the YggdraSIM release that carries these pages.

## Installing UrdOS

The [installation guide][urdos-install] has the downloads for Linux, Windows and macOS, what a build from source needs
and where each dependency comes from.

## Certificates and development kit

UrdOS ships no certificate, no SGP.26 test key and no Java Card development kit.
You bring them, and [your own certificates and development kit][urdos-own-material]
has the steps: a CI, EUM and eUICC chain for a card, the SGP.26 files for the
tests, and what a development kit is for (UrdOS 1.0.0 uses none). The card and
YggdraSIM's SM-DP+ or eIM have to trust the same CI:
[Load Certificates and Configuration](../how-to/load-certificates-and-config.md)
is YggdraSIM's side of it.

## Ground rules

- Test identifiers only: SGP.26 EIDs (`89049032...`), IMSI `001 01 ...`,
  ICCID `8988...`, names under `example.test`, addresses from RFC 5737. No
  live profile, key or operator data belongs on the card.
- Select readers by name. A virtual reader driver puts its readers ahead of
  the physical ones, so an index names a different card depending on what is
  installed.
- Writing a board is its owner's step. These pages never write one; the
  [Pico 2 page](pico2-usb-link.md) starts from a board that already runs
  UrdOS.
- A session with a modem drives a real radio. The
  [modem runbook](hil-bridge-modem.md) keeps the radio off while the modem
  holds a card with a test identity.

--8<-- "site-docs/_includes/urdos-links.md"
