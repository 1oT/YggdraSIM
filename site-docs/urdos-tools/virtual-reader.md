---
title: UrdOS behind the Virtual Reader
tags:
  - urdos
  - vpcd
  - pcsc
---
<!--
SPDX-License-Identifier: GPL-3.0-or-later
Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# UrdOS behind the Virtual Reader

`urdos-host --vpcd` puts the UrdOS card into a PC/SC virtual reader. Every
tool that opens a PC/SC reader then finds the card as it finds a physical one:
YggdraSIM's shells, the HIL bridge, and tools outside YggdraSIM. This is the
route the [modem runbook](hil-bridge-modem.md) and the
[board runbook](pico2-usb-link.md) take.

Inside YggdraSIM alone, the [card backend plugin](card-backend.md) needs no
reader at all.

## Prerequisites

- UrdOS built, and a card for it: an image (`--image`, a UICC) or a flash file
  with a platform and an identity (`--flash`, an eUICC). Both are made as
  UrdOS's [Card images][urdos-card-images] page describes. The eSIM runbooks
  need the flash file.
- the PC/SC service `pcscd` and the virtual smart card driver `vpcd`
  (Debian package `vsmartcard-vpcd`). Installing it restarts the PC/SC
  service under any reader in use.

!!! warning "Reader numbers shift"
    While the driver's file `/etc/reader.conf.d/vpcd` is in place, the driver
    adds two virtual readers in front of the physical ones, so a physical
    reader that was index 0 becomes index 2. Name the reader in every command.
    The driver also listens on every interface (ports 35963 and 35964) while it
    is loaded.

## Start the card

```bash
build/host/urdos-host --flash <card.flash> --vpcd --stay
```

`--vpcd [host[:port]]` connects to the driver (default `127.0.0.1:35963`), and
the card is in the reader the driver names `Virtual PCD 00 00`. `--stay` comes
last: when the PC/SC service ends and takes its virtual reader along, the card
waits and connects again when the reader returns. With `--flash` what the card
writes is in the file after every operation. The other flags (`--t1`, `--log`,
`--noise`) are on UrdOS's [urdos-host flags][urdos-host-flags] page.

Stop the card with Ctrl-C in its terminal, or by its own process number.

## Find the reader and name it

```bash
python -m Tools.HilBridge.main --list-readers
```

The listing gives each reader with its index. Use the exact name from it,
`Virtual PCD 00 00`, in every command:

```bash
python -m SCP11.live --reader "Virtual PCD 00 00" --cmd "DISCOVER; STATUS; LIST; EXIT"
```

`DISCOVER` shows the eUICC's EID; the test identity's begins `89049032`, the
SGP.26 test EUM.

| Tool | How it takes the reader |
| --- | --- |
| eSIM Management console (`SCP11.live`), Local SM-DP+ shell (`SCP11.local_access`), SCP03 admin shell (`SCP03`) | `--reader "<name>"`, resolved by exact name |
| eIM Local shell (`SCP11.eim_local`) | `--reader "<name>"` for its card verbs |
| SCP80 OTA shell (`SCP80`) | `--reader "<name>"`, or `set reader_name` in the shell |
| HIL supervisor and bridge | `--reader-name "<name>"`, a case-insensitive substring; give the full name |

A name that matches no reader is refused before any APDU is sent; nothing
falls back to index 0.

!!! note "Choose the reader backend"
    While a virtual card backend (`sim`, or the `urdos` plugin) is selected,
    every reader name reaches that backend's card, not PC/SC. For the virtual
    reader, select `reader`: `YGGDRASIM_CARD_BACKEND=reader`, or
    `yggdrasim --card-backend reader`.

## T=1

`urdos-host ... --t1` offers T=1 in the ATR. Under T=1 the card answers a
command's data in its response itself, with no `61 xx` and GET RESPONSE
([UX-26][urdos-ux26]). YggdraSIM's ES10 paths send STORE DATA with Le, which
a T=1 card needs to return data.

## Related pages

- [Card Backend Plugin](card-backend.md)
- [Getting Started](../getting-started.md)
- UrdOS: [the workstation card][urdos-workstation-card], [card images][urdos-card-images]

--8<-- "site-docs/_includes/urdos-links.md"
