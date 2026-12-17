---
title: SCP03 Administration of UrdOS
tags:
  - urdos
  - how-to
  - scp03
  - globalplatform
---
<!--
SPDX-License-Identifier: GPL-3.0-or-later
Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# SCP03 Administration of UrdOS

## Goal

Open a GlobalPlatform SCP03 secure channel from the
[SCP03 admin shell](../subsystems/scp03.md) to a security domain on a
UrdOS card and run commands inside it. The card's side of the session (the
key sets it takes, the security levels, how a session ends) is UrdOS's
[GlobalPlatform secure channels][urdos-flow-gp] flow.

## Prerequisites

- the UrdOS tree built, and a working folder `$LAB` outside it
- the virtual reader ([Virtual Reader](virtual-reader.md)), the reader
  backend selected
- key values of your own, for test only: 32 hex digits for each AES-128 key
  below

## Steps

1. Give the card a security domain with an SCP03 key set. The card's files
   come from a text script, and a domain is two kinds of line in it
   (UrdOS's [image script][urdos-image-script] page). Copy
   `tests/data/reference.prov` from the UrdOS tree to `$LAB/domain.prov` and
   insert these lines before its last two lines (`seed` and `end`):

    ```text
    sd   index=0 aid=A000000151000000 privileges=82DC00 lcs=0F
    key  sd=0 version=30 id=01 type=88 mac=08 data=<ENC key>
    key  sd=0 version=30 id=02 type=88 mac=08 data=<MAC key>
    key  sd=0 version=30 id=03 type=88 mac=08 data=<DEK key>
    ```

    Key version `30` is SCP03's range; `id` `01` to `03` are ENC, MAC and
    DEK; type `88` is AES.

2. Write the image and start the card:

    ```bash
    build/host/urdos-mkimage "$LAB/domain.prov" "$LAB/domain.img"
    build/host/urdos-host --image "$LAB/domain.img" --vpcd --stay
    ```

3. Give the shell the same key set, in a runtime root of its own so that lab
   keys never mix with the keys of a real card. The file is
   `Workspace/SCP03/keys.ini` under that root:

    ```bash
    export YGGDRASIM_RUNTIME_ROOT="$LAB/runtime-scp03"
    mkdir -p "$YGGDRASIM_RUNTIME_ROOT/Workspace/SCP03"
    ```

    ```ini
    [KEYS]
    scp03_kenc = <ENC key>
    scp03_kmac = <MAC key>
    scp03_dek = <DEK key>
    scp03_kvn = 30
    aid = A000000151000000
    ```

4. Open the channel, naming the reader, and list the registry inside it:

    ```bash
    python -m SCP03 --reader "Virtual PCD 00 00" --cmd "AUTH-SD; APPS; EXIT"
    ```

    `AUTH-SD` runs INITIALIZE UPDATE and EXTERNAL AUTHENTICATE with the key
    set and checks the card cryptogram; the commands after it are wrapped in
    the session. Over T=0 an answer that comes by `61 xx` is fetched with a
    plain GET RESPONSE, outside the session, and its R-MAC checked over the
    whole response.

## The card's own domain

A card made by `urdos-build` also has the ISD-A, UrdOS's own security domain,
with SCP03 key sets the image's configuration gives
([urdos-build][urdos-build]). The same shell reaches it with the ISD-A's AID
and key set in `keys.ini`.

## Pitfalls

- A key set the card does not hold fails like a wrong key: check the version
  and the three keys on both sides first.
- The shell's `INFO` resets the card first, which ends the session.
- `MANAGE-PROFILE` after `AUTH-SD` reaches the ISD-R on its own logical
  channel, plain, and leaves the open session alone.
- Under T=1 (`urdos-host ... --t1`) the ES10 commands carry Le so that the card
  returns their data.

## Related pages

- [SCP03 Admin Shell](../subsystems/scp03.md)
- [GlobalPlatform](../concepts/globalplatform.md)
- UrdOS: [image script][urdos-image-script], [GlobalPlatform secure channels][urdos-flow-gp]

--8<-- "site-docs/_includes/urdos-links.md"
