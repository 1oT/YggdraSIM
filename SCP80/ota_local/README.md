<!--
SPDX-License-Identifier: GPL-3.0-or-later
Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# Local OTA platform

An OTA platform on the operator's own machine, built the way the Local eIM
(`SCP11/eim_local/`) is: a service with its own store, an operation queue per
card, and three surfaces (the shell `python -m SCP80.ota_local`, the Command
Center leaf Local OTA under Card Administration, and the MCP shell gate
`ota_local`). Every surface calls `service.OtaPlatform`.

## SCP80 (ETSI TS 102 225 v19, 3GPP TS 31.115 v19, ETSI TS 102 226 v19)

- A card record names its EID and ICCID, which key its counters, and its
  route: `reader` (a PC/SC reader by exact name, or the simulated card when
  `YGGDRASIM_CARD_BACKEND=sim`) or `export`.
- A key set belongs to a card, a security domain and a TAR: KIc, KID, their
  indicators and the SPI (TS 102 225 v19 clause 5.1.1). The OTA shell's
  packet builder writes the Command Packet the SPI asks for: ciphered or not
  (SPI1 b3), with no checksum, a redundancy check (CRC 16 or CRC 32 as the
  KID names, clause 5.1.3.2) or a cryptographic checksum (SPI1 b2-b1). A
  digital signature is reserved and refused, for the command and the PoR,
  and so is a redundancy check whose KID names no CRC. The PoR is asked by
  the ENVELOPE's response data or by SMS-SUBMIT (SPI2 b6).
- A script is one C-APDU a line. Compact (TS 102 226 v19 clause 5.1.1): case 1
  takes P3 '00', case 4 loses its Le, and a case 2 command or GET RESPONSE may
  only be last. Expanded (clause 5.2.1): 'AA' with a length or 'AE' '80' ...
  '00 00', with `@immediate <hex>`, `@error-action <hex>` and `@chain <hex>`
  (the last only first).
- Counters are the OTA shell's (`SCP80/counters.py`, file
  `SCP80/ota_counters.json` in the workspace), so the shell and the platform
  never reuse each other's counter. A counter is taken only when the route is
  open and the card's EID and ICCID agree with the record; it is spent when
  the packet is delivered, and confirmed only by a PoR whose checksum verifies
  (or one asked without security that reports a counter error).
- The PoR is deciphered and its checksum (CC or RC) verified here (TS 102 225
  v19 clause 5.2; the checksum covers the UDH '02 71 00', RPL and RHL, TS
  31.115 v19 clause 4.4), then read by the OTA shell's `Transport.decode_por`: compact
  answers by Table 5.1, expanded ones by Tables 5.10 and 5.10a.
- `EXPORT` hands out the Command Packet and its ENVELOPEs for another way to the
  card, such as an SMSC; `POR` reads back what came
  of it: a SEND SHORT MESSAGE, the ENVELOPE's response data or the SMS-SUBMIT
  TPDUs.

## SCP81 (GlobalPlatform Card Specification v2.2 Amendment B v1.2)

- `TRIGGER` queues the Administration Session Triggering Message (clause 3.7,
  Table 3-3) as an SCP80 operation to the domain's TAR; `PARAMS` queues the
  STORE DATA of the Administration Session Parameters (clause 3.8, Table
  3-4), with the RAS address (clause 3.8.1), the security parameters (clause
  3.8.2) and the Session Retry Policy (clause 3.8.3).
- `SERVE start` runs the Remote Administration Server in the background
  (`scp81.py`, pid in `ras.json` of the store): TLS 1.2 with the suites of
  Table 3-2 (TLS_PSK_WITH_AES_128_CBC_SHA256, TLS_PSK_WITH_NULL_SHA256) and
  TLS 1.3 in PSK mode with TLS_AES_128_CCM_SHA256 and TLS_AES_128_GCM_SHA256,
  Python 3.13's PSK callbacks. Python's ssl cannot set the TLS 1.3 suites, so
  the background server runs under an OpenSSL configuration that names them
  (`ras-openssl.cnf` in the store, as OPENSSL_CONF); a server started in
  process offers OpenSSL's defaults and notes a session on a suite outside
  Table 3-2. The PSK Identity the card
  presents names its key set; the key is used as loaded (key type '85',
  clauses 3.1 and 3.9). TS 102 225 v19 defines no key derivation for it.
- A session serves the scripts queued for that key set, one per response (200
  with X-Admin-Next-URI, then 204 to end, clause 3.4.2), with the content type
  of RAM or of the ETSI command data (TS 102 225 v19 clause 8) and
  X-Admin-Targeted-Application for an RFM instance. A connection broken inside
  the dialog leaves the session open for a resume (clause 3.5); each resume is
  held against the domain's retry counter and delay (clause 3.8.3). A resume
  that comes while the old connection is still held (the card lost its bearer
  without closing) takes the session over.
- A key set may name the interval at which its domain is expected to open a
  session of its own (clause 3.7: "an internal event, for example a timer");
  `SESSIONS` reports a domain past it. The Amendment does not say how the
  card's timer is set, so the interval is the platform's expectation only.

## Store

`YGGDRASIM_LOCAL_OTA_STORE` (default `~/.yggdrasim/local_ota/`):
`local_ota.sqlite3` (0600; key values are kept in clear) and, while the
server runs, `ras.json` and `ras.log`.
