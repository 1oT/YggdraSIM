---
title: HIL Bridge from a Modem to UrdOS
tags:
  - urdos
  - how-to
  - hil
  - simtrace2
---
<!--
SPDX-License-Identifier: GPL-3.0-or-later
Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# HIL Bridge from a Modem to UrdOS

## Goal

Let a modem use a UrdOS card as its SIM. The chain is the one of
[Run a HIL Capture](../how-to/run-hil-capture.md), with the physical card
replaced by `urdos-host` behind the virtual reader:

```mermaid
flowchart LR
    Modem(["modem"]) --- ST2["SIMtrace2<br/>stock card emulation"]
    ST2 --- Bridge["HIL supervisor<br/>and bridge"]
    Bridge --- Reader["virtual reader<br/>Virtual PCD 00 00"]
    Reader --- Host["urdos-host --flash"]
```

The SIMtrace2 keeps its stock card-emulation firmware; nothing is written to
it. The same chain reaches a Pico 2 when `urdos-host --link` takes the place
of `urdos-host --flash` ([Pico 2 over the USB Link](pico2-usb-link.md)).

## Keep the radio off

A modem that holds a card with a test identity should not attach to a
network:

- start the bridge without the modem's AT port. Leave out
  `--modem-at-device`: with it, the supervisor sends `AT+CFUN=0;+CFUN=1` once
  the card path is up, which turns the radio on;
- keep the modem's radio off (`AT+CFUN=4`, typed in your own terminal) for the
  whole session;
- select the reader by name;
- stop each process by its own process number.

## Prerequisites

- the YggdraSIM HIL supervisor, `osmo-remsim-client-st2` and a SIMtrace2 in
  card emulation, as in
  [Install RemSIM / APDU Streaming](../how-to/install-remsim-apdu-streaming.md)
- the virtual reader ([Virtual Reader](virtual-reader.md))
- a flash file with a USIM that has an IMSI. Make it from the TS.48 test
  profile as UrdOS's [Card images][urdos-card-images] page describes; its
  identity is a test one.
- a working folder `$LAB`

## Steps

1. Set the modem's radio off from your own terminal: `AT+CFUN=4`.

2. Start the card on a copy of the flash file, so that what the modem writes
   leaves the original as it was:

    ```bash
    cp <ts48.flash> "$LAB/session.flash"
    build/host/urdos-host --flash "$LAB/session.flash" --vpcd --stay
    ```

3. Start the supervisor with a runtime root of its own, the reader named in
   full, and no AT port:

    ```bash
    env -u YGGDRASIM_HIL_MODEM_DIAG YGGDRASIM_RUNTIME_ROOT="$LAB/runtime-hil" \
      yggdrasim-hil-supervisor \
        --reader-name "Virtual PCD 00 00" \
        --host 127.0.0.1 --port 9997 --advertise-host 127.0.0.1 \
        --card-trace --gsmtap-capture-path "$LAB/session.pcap"
    ```

    `--reader-name` is a case-insensitive substring; the full name avoids a
    second match. `env -u` clears a DIAG mirror set in the environment, and the
    runtime root of its own keeps stored overrides of other work out of the
    session. The supervisor resets the SIMtrace2 on USB once and starts
    `osmo-remsim-client-st2` with the card's ATR.

4. Check the health files as in [Run a HIL Capture](../how-to/run-hil-capture.md):
   `state/hil_bridge_supervisor.json` under the runtime root shows
   `status: running` and `usbPresent: true`, and
   `state/hil_bridge_card_relay.json` shows a non-empty `atr`.

5. Let the modem activate the card with its radio still off (`AT+CFUN=0`, then
   `AT+CFUN=4`), and read `AT+CPIN?`, `AT+CCID` and `AT+CIMI`: the SIM is
   ready with the profile's ICCID and test IMSI.

6. Watch the traffic. `$LAB/session.pcap` holds every APDU as GSMTAP;
   Wireshark opens it, and a live Wireshark on UDP 4729 shows the bridge's
   mirror.

7. Close in this order, each by its process number: the supervisor, then the
   card. Reset the SIMtrace2, or wait until it is idle, before the modem gets
   its radio back: a modem whose board still presents a card with nothing
   behind it can leave its AT port silent for a while.

## What the card shows a modem

The card answers the ATR and a PPS, then the files a USIM bring-up reads; a
SELECT of a file the image does not have answers `6A 82`. UrdOS replays a
modem's recorded bring-up against the card on every change, so these answers
stay as they were ([the workstation card][urdos-workstation-card], "The
replay"). The workstation and the board answer alike; where their timing
differs is on UrdOS's [Operation][urdos-operation] pages.

## Pitfalls

- A second PC/SC client cannot open the reader while the bridge owns it.
- The PC/SC service ends when nobody uses it and takes its virtual reader
  along; `--stay` is what brings the card back.
- A SIMtrace2 with other firmware enumerates on USB, but the relay never
  comes up.
- Putting an SMS-PP ENVELOPE from the workstation onto the card behind the
  bridge is an opt-in, off by default: `--allow-envelope-injection` on the
  bridge, or on the supervisor, which passes it to the bridge it starts.

## Related pages

- [HIL Bridge](../subsystems/hil-bridge.md)
- [HIL Model](../concepts/hil-model.md)
- [Run a HIL Capture](../how-to/run-hil-capture.md)
- [Pico 2 over the USB Link](pico2-usb-link.md)

--8<-- "site-docs/_includes/urdos-links.md"
