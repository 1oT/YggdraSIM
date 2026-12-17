---
title: Pico 2 over the USB Link
tags:
  - urdos
  - how-to
  - pico2
  - usb
---
<!--
SPDX-License-Identifier: GPL-3.0-or-later
Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# Pico 2 over the USB Link

## Goal

Drive the UrdOS card on a Raspberry Pi Pico 2 with YggdraSIM's tools, through
the same virtual reader as the workstation card. `urdos-host --link` stays the
reader's end: it does not run the card itself, it forwards the reader's power
on, power off, reset and each APDU over the board's USB serial port to the
card on the board, and passes the answers back.

```mermaid
flowchart LR
    Tools["YggdraSIM shells"] --> Reader["virtual reader"]
    Reader --> Host["urdos-host --link"]
    Host -- "USB serial" --> Board["Pico 2<br/>UrdOS card"]
```

The link, its frames and its timeouts are UrdOS's register page
[UX-01][urdos-ux01]. A modem can sit in front of this chain as in
[HIL Bridge from a Modem to UrdOS](hil-bridge-modem.md).

!!! warning "Writing the board is the owner's step"
    This page starts from a board that already runs UrdOS. Building the
    firmware, its store and the board file, and putting them on the board,
    are UrdOS's [Pico 2][urdos-pico2] and [urdos-build][urdos-build] pages,
    and the step is the board owner's. No YggdraSIM tool writes a board.

## Rehearse without a board

Both ends of the link are `urdos-host`, so one process can play the board on a
pseudo terminal while YggdraSIM uses another as the board's host:

```bash
# terminal 1: the workstation card plays the board
build/host/urdos-host --flash "$LAB/card.flash" --serve-link "$LAB/board"

# terminal 2: the host side, behind the virtual reader
build/host/urdos-host --link "$LAB/board" --vpcd --stay
```

`--serve-link` prints `urdos-host: link on /dev/pts/<n>` and makes
`$LAB/board` a symbolic link to it. Every runbook in this section then works
unchanged on `Virtual PCD 00 00`.

## The board

1. Plug the board in. It appears as a USB serial port, `/dev/ttyACM<n>`;
   `ls -l /dev/serial/by-id/` gives a name that stays the same between
   plug-ins.

2. Check that the card answers, without a reader:

    ```bash
    build/host/urdos-host --link /dev/ttyACM<n> --stdin
    ```

    Type `atr`, `on`, then `00A40004023F00`: the ATR of the build, then `61 xx`
    for the MF's FCP, which `00C00000xx` fetches. A board that does not answer
    ends the program with "no card answers the link".

3. Put it behind the virtual reader:

    ```bash
    build/host/urdos-host --link /dev/ttyACM<n> --vpcd --stay
    ```

    With `--stay`, a board that is reset or unplugged takes the card out of
    the reader as a card taken out would, and the card comes back when the
    board answers again. The host never makes up an answer.

4. Use YggdraSIM by the reader's name, as in every other runbook of this
   section.

Or, from inside YggdraSIM, the [card backend plugin](card-backend.md) in
`usb` mode:

```text
urdos> SET mode usb
urdos> SET device /dev/serial/by-id/<name>
urdos> START
```

The store is on the board in this mode, so snapshot, restore and factory
reset are refused.

## Pitfalls

- A desktop's modem manager may open a new serial port to ask whether it is a
  modem. If it opens the board's, keep it away from the port with a rule of
  your system before you trust a run.
- Do not open the port at 1200 baud: the board's USB serial resets it into its
  boot loader then. `urdos-host` sets 115200.
- Behind a modem the SIMtrace2 sends NULL procedure bytes while the host
  waits, so a command may take longer on the board than on the workstation.

## Related pages

- [HIL Bridge from a Modem to UrdOS](hil-bridge-modem.md)
- [Virtual Reader](virtual-reader.md)
- UrdOS: [the Pico 2][urdos-pico2], [UX-01: the USB link][urdos-ux01]

--8<-- "site-docs/_includes/urdos-links.md"
