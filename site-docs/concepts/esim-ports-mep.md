---
title: eSIM Ports and Multiple Enabled Profiles
tags:
  - concepts
  - esim
  - mep
---
<!--
SPDX-License-Identifier: GPL-3.0-or-later
Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->


# eSIM Ports and Multiple Enabled Profiles

An eUICC with Multiple Enabled Profiles (MEP, SGP.22 v3.1 §2.12) runs several
Profiles at once, each on its own eSIM Port. On the card's contacts an eSIM Port
is a Logical SIM Interface (LSI): one Logical Secure Element (LSE) per LSI, each
with its own file selection, PIN state, secure channel sessions and toolkit
session (TS 102 221 v18.4 §11.1.25). YggdraSIM reaches each port as a
connection of its own, over one physical card.

## The card session

The card session (`yggdrasim_common/esim_ports.py`) is the one owner of a card
that offers LSIs. It is begun for a reader the first time a port is asked for:

1. The ATR is read. A card whose first TB(i) after T = 15 lacks b8 and b1 offers
   no LSIs (TS 102 221 v18.4 Table 6.7): it is a single-interface card and no
   session is begun. Port 0 and the ISD-R are the card as before; any other port
   is refused with that reason.
2. MANAGE LSI configure LSIs (P1 '04') is sent once, before any other command of
   the card session (TS 102 221 v18.4 §11.1.25.2). It proposes the MEP modes
   ('90', in order of preference) and the number of Profiles to enable ('91')
   (SGP.22 v3.1 §3.4.1.1, Table 6d). The answer gives the highest LSI ('80') and
   the joint mode, first in its '90'.
3. A card that refuses configure LSIs, or answers no joint mode, is reported as
   "LSIs refused" with its status word; only port 0 is reachable then. A reader
   that cannot select LSIs without a PPS exchange (PPS2) is the usual cause.
4. `--mep-preagreed MODE:LSIS` takes a configuration agreed outside the
   interface (TS 102 221 v18.4 §7.5) in place of configure LSIs. It is shown as
   "pre-agreed, not checked".

Each port is a view of the session. A command on a port sends MANAGE LSI select
LSI (P1 '00') only when the wire is on another LSI. A port's first open, and its
reset, are MANAGE LSI reset LSE (P1 '01'), which answers that LSE's ATR and leaves
the other ports alone. A physical reset of the card ends the session for every
port; a view opened before it reports the reset once and then reattaches.

The session keeps the wire on one LSI while an answer is owed: a '61xx' is
followed by its GET RESPONSE on the same LSI (TS 102 221 v18.4 §12.1.1), and a
'91xx' by its FETCH and TERMINAL RESPONSE. A raw MANAGE LSI from a tool or a user
is refused: the session is the only sender of MANAGE LSI.

## The three modes

| Mode | ISD-R | Ports with a Profile | Enable and Disable |
|---|---|---|---|
| MEP-A1 | port 0 only | 1 and up | sent on port 0; Enable names the Target Port (`targetEsimPort`); refreshFlag the operator's choice, set by default |
| MEP-A2 | port 0 only | 1 and up | sent on port 0; no Target Port, the eUICC picks one and answers it; the refreshFlag is never set |
| MEP-B | one port at a time | 0 and up | sent on the Target Port; the refreshFlag is always set |

SGP.22 v3.1 §3.2.1, §3.2.2, §5.7.16 and §5.7.17 give these rules. With the
refreshFlag set, YggdraSIM sends TERMINAL PROFILE on the Target Port first, and on
port 0 under MEP-A1, where the LSI COMMAND arrives (§3.2.1; without it the eUICC
answers commandError). The LSI COMMAND (TS 102 223 V18.3 §6.4.45) is answered by
STATUS on each LSI it names, after which the REFRESH is fetched on the Target
Port. A REFRESH in UICC Reset mode resets that port's LSE only.

Under MEP an Enable disables implicitly only the Profile on the Target Port
(§5.7.16), so the shells' auto-disable looks at that port alone, and not at all
under MEP-A2.

The ISD-R is one and is not multi-selectable (§3.4.1). Under MEP-B the ISD-R
view holds it on its Command Port and moves it only between RSP sessions
(§3.0.3): a move while a session is open is refused.

## The port list

`enabledOnEsimPort` ('9F24') is not among the default ProfileInfo objects
(§5.7.15), so the port list is read with a tag list that names it. It is read at
`PORTS`, and after every Enable, Disable and Delete. A port whose Profile changed
drops its state (PIN state, cached files, toolkit session).

## In the shells

Every card shell takes:

- `--esim-port {N|isdr|ask}`: the port the shell runs on. `ask` lists the ports
  and asks; without a terminal the eSIM Management shells take the ISD-R and the
  profile shells stop with the list.
- `--mep-preagreed MODE:LSIS`: a pre-agreed configuration.
- `--mep-modes A1,A2,B`: the modes proposed, in order of preference.

Without `--esim-port` a shell uses the card's default interface. With it, the
shell prints one line under its start banner, for example
`eSIM port: 2 of 0-2 | MEP-A1 (agreed) | ICCID 89882000000000000002`.

| Verb | Meaning |
|---|---|
| `PORTS` | One line per port: its Profile, its name, whether CAT is initialised; `i)` the ISD-R in the eSIM Management shells. |
| `PORT <n>` | Profile shells: move to port n. The secure channel and selection stay with the old port; the SCP80 shell reads the new port's ICCID, so its counters follow it. eSIM Management shells: move the ISD-R (MEP-B only). |
| `PORT RESET` | Reset the current port's LSE. |

`ENABLE-PROFILE <id> [port=N] [refresh=yes|no]` and
`DISABLE-PROFILE <id> [refresh=yes|no]` give the Target Port and the refreshFlag in
eSIM Live, the local SM-DP+ shell and the local eIM shell. A request against the
mode's rules (a refreshFlag under MEP-A2, none under MEP-B, an MEP-A1 Enable without
a Target Port above 0) is refused before it is sent, with the clause.

## In the GUI

A card that offers LSIs shows the port strip above the workspace: "Open ports"
begins the card session, then an ISD-R tab and one tab per port. Each action runs
on the active tab's port; an action of the eSIM Management scope always runs on
the ISD-R. The APDU dock tags each row with its port.

## Two processes, the relay and the HIL bridge

A card session belongs to one process. For two shells on one card, run the card
bridge with `--esim` on the reader and start each shell with `--remote-card-url`
and `--esim-port`; leases are held per port. The HIL bridge follows the modem's
own MANAGE LSI in pass-through and sends a relayed command for another port
between two modem exchanges, selecting the modem's LSI again after it. With
`--esim-port N` the bridge binds the modem to port N alone.

## The simulator

The simulated eUICC offers LSIs once an MEP configuration is set in its store
(`"mep"` in `euicc.json`): MANAGE LSI by Table 11.34c, the three modes, the port of
each Profile, and one LSE per port. Without it the simulator is a single-interface
card as before.

## SGP.32

SGP.32 v1.3 does not define MEP. The IoT paths (the IPA, the eIM and its PSMOs)
run on the ISD-R view, which is port 0 under MEP-A1 and MEP-A2; a PSMO enable keeps
the single-interface rule.

## Related pages

- [Enable, Disable, Delete a Profile](../how-to/enable-disable-delete-profile.md)
- [ETSI UICC](etsi-uicc.md)
- [RSP Architecture](rsp-architecture.md)
- [HIL Model](hil-model.md)
