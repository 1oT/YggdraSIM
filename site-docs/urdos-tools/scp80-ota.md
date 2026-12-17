---
title: SCP80 OTA to UrdOS
tags:
  - urdos
  - how-to
  - scp80
  - ota
---
<!--
SPDX-License-Identifier: GPL-3.0-or-later
Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# SCP80 OTA to UrdOS

## Goal

Send a secured packet from the [SCP80 OTA shell](../subsystems/scp80.md)
to a UrdOS card, have the card run the command script in it through remote
file management (RFM), and read the Proof of Receipt (PoR) the card sends
back. The card is the receiving side of TS 102 225 (secured packets),
TS 102 226 (RFM and RAM) and TS 31.115 (secured packets in SMS-PP); what it
does with a packet is UrdOS's [remote management][urdos-remote-management]
page and its [RFM and RAM][urdos-flow-rfm] flow.

## Prerequisites

- the UrdOS tree built, and a working folder `$LAB` outside it
- the GSMA TS.48 generic test profile in its variant with RAM and RFM
  (`NoBERTLV`, not `NoRAMRFM`)
- the virtual reader ([Virtual Reader](virtual-reader.md)), the reader
  backend selected

## Steps

1. Make a card image from the package. `urdos-mkimage --package` runs the
   card's own package interpreter, so the image holds what a download of the
   package would install: the profile's security domain with its key sets and
   its RFM instances. The CSIM comes out first, as in
   [Download a Profile](download-a-profile.md):

    ```bash
    python3 tests/saip_edit.py "<TS.48 NoBERTLV package>.der" "$LAB/ts48-rfm.der" --without-csim
    build/host/urdos-mkimage --package "$LAB/ts48-rfm.der" "$LAB/rfm.img"
    ```

    The tool prints `installed`. The image's RFM instances have the TARs
    `B0 01 20` (the UICC's file system), `B0 01 40` (the USIM's) and
    `B0 01 41` (the ISIM's).

2. Start the card:

    ```bash
    build/host/urdos-host --image "$LAB/rfm.img" --vpcd --stay
    ```

3. Open the OTA shell on the reader, by name, with a runtime root
   of its own so that the lab settings stay out of other work (the shell
   writes `SCP80/ota_config.ini` and its counters there):

    ```bash
    export YGGDRASIM_RUNTIME_ROOT="$LAB/runtime-scp80"
    mkdir -p "$YGGDRASIM_RUNTIME_ROOT"
    python -m SCP80 --reader "Virtual PCD 00 00"
    ```

4. Set the shell up for the profile's key set of key version 2 (AES, so `22`
   for both indicators) and for a reader send. The key values are the TS.48
   package's own published test keys:

    ```text
    [SCP80] > set transport reader
    [SCP80] > set kic_indicator 22
    [SCP80] > set kid_indicator 22
    [SCP80] > set kic 000102030405060708090A0B0C0D0E0F
    [SCP80] > set kid 000102030405060708090A0B0C0D0E0F
    [SCP80] > set tar B00120
    [SCP80] > show
    ```

    The shell's default SPI `1621` asks for a cryptographic checksum,
    ciphering, a counter higher than the card's, and a PoR by SMS-SUBMIT.

5. Send a script that selects EF.ICCID and reads it, in the compact format:

    ```text
    [SCP80] > send 00A4000C022FE2 00B000000A
    ```

    The card answers the ENVELOPE with a proactive SEND SHORT MESSAGE that
    carries the PoR, which the shell fetches and reads. Its `[POR]` line gives
    the status, and the data holds the ICCID's bytes and `90 00`.

6. Send the same script in the expanded format:

    ```text
    [SCP80] > send AA10 2207 00A4000C022FE2 2205 00B000000A
    ```

    The shell reads the expanded answer as a Response Scripting template.

## Counters

The card keeps a counter per security domain, key version and TAR
([UD-03][urdos-ud03]) and takes a packet only with a counter higher than the
one it holds. The shell keeps its counters per card, key set and TAR, in
`Workspace/SCP80/` of the runtime root; `counters` shows them. A
PoR with the status "counter low" means the card holds a higher one: `set cntr`
with a higher value and send again.

## Pitfalls

- With `transport` left at `print` the shell only prints the envelope. That
  is a dry run and sends nothing.
- A script longer than one short message goes as a concatenated SMS. The
  shell writes the Command Packet Identifier in the first segment only; UrdOS ignores one in a later segment either way.
- Keep key values to test material. The card holds no live key.

## Related pages

- [SCP80 OTA Shell](../subsystems/scp80.md)
- [SCP80 OTA](../concepts/ota-scp80.md)
- UrdOS: [remote management][urdos-remote-management], [UD-03][urdos-ud03]

--8<-- "site-docs/_includes/urdos-links.md"
