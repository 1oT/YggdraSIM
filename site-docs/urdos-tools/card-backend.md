---
title: UrdOS as a Card Backend
tags:
  - urdos
  - plugins
  - card-backend
---
<!--
SPDX-License-Identifier: GPL-3.0-or-later
Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# UrdOS as a Card Backend

UrdOS comes with a YggdraSIM plugin that adds a third card backend, `urdos`,
beside `reader` and `sim`. It is chosen and switched as the other two are, so
the same shell, GUI page or MCP tool runs against a physical card, the Python
simulator or UrdOS without a change. The plugin also adds a module to the GUI
Command Center and an entry to the launcher's main menu, from which the
virtual card's image and life are managed.

The plugin is UrdOS's code. It lives in the UrdOS repository under
`integrations/yggdrasim/urdos/` and uses the card backend capability of
YggdraSIM's [plugin contract](../internals/plugin-contract.md#card-backends).

## What the plugin does

| Part | What it gives |
| --- | --- |
| Card backend `urdos` | every card connection of YggdraSIM reaches the UrdOS card, whatever reader it names; the reader list shows one reader, `UrdOS Card` |
| Launcher entry `U` | "UrdOS card - image, life and backend": a prompt on the plugin's command language |
| GUI module "UrdOS card" | the same command language as actions, a command line, a status pill and the card's log |
| The card's life | an image built by `urdos-build`, start, stop, reset, factory reset, snapshot and restore of the card's store file |

The card is always `urdos-host`, the workstation card of UrdOS, in one of three
modes:

| Mode | `urdos-host` is started as | Use |
| --- | --- | --- |
| `process` (the default) | `urdos-host --flash <store> --stdin` | APDUs go over a pipe to the child process; no PC/SC, no system file, no root |
| `vpcd` | `urdos-host --flash <store> --vpcd [host[:port]] --stay` | the card behind the virtual reader for tools outside this process; the plugin reaches it through PC/SC by the reader's name (default `Virtual PCD 00 00`) |
| `usb` | `urdos-host --link <device> --stdin` | the card on a Pico 2 at the end of the USB link; the store is on the board, so snapshot, restore and factory reset are refused |

`SET t1 on` adds `--t1` in the first two modes: the card offers T=1 in its
ATR. The flags themselves are on UrdOS's
[urdos-host flags][urdos-host-flags] page.

## Install

1. Build UrdOS, so that `build/host/urdos-host` and `build/host/urdos-mkimage`
   exist in its tree. See UrdOS's [Getting started][urdos-getting-started].

2. Link the plugin folder into the runtime root's `plugins/` folder. A link,
   not a copy: the plugin finds the UrdOS tree it came from through it.

    ```bash
    ln -s <urdos tree>/integrations/yggdrasim/urdos <runtime root>/plugins/urdos
    ```

    In a source checkout the runtime root is the checkout itself; see
    [Runtime Root](../reference/runtime-root.md). `URDOS_TREE` names another
    UrdOS tree if the link cannot be followed back.

3. Allow plugins for the session:

    ```bash
    export YGGDRASIM_ALLOW_PLUGINS=1
    ```

    The loader's one-line note on standard error names `urdos/` among the
    plugins it loaded.

## Make the card's image

The plugin's card runs on a store file that `urdos-build` makes from one
configuration file. The configuration (its `[board] target` is `workstation`
for this card) is described on UrdOS's [urdos-build][urdos-build] page; every
certificate and key it names is a file you supply, from test material only.

In the launcher, press `U`, then:

```text
urdos> SET config <path>/card.toml
urdos> CHECK
urdos> BUILD
urdos> START
urdos> STATUS
```

`CHECK` lists every refusal with its place and clause. `BUILD` writes the
store and keeps a pristine copy beside it for `FACTORY-RESET`; no board file
is written. `BUILDER` opens `urdos-build`'s own window on `127.0.0.1` instead.

The plugin keeps its settings, the store and the snapshots under
`Workspace/urdos/` of the runtime root, or under `URDOS_YGGDRASIM_STATE` when
that is set. The store's default name is `card/store.flash` there; `SET store`
names another file.

## Choose the backend

| Surface | How |
| --- | --- |
| Command line | `yggdrasim --card-backend urdos` |
| Environment | `YGGDRASIM_CARD_BACKEND=urdos` |
| Launcher | `[C] Card Backend / Simulator Settings`, then the `P` key of "Use UrdOS (plugin backend urdos)" |
| UrdOS module | `BACKEND urdos` (or `sim`, `reader`); the choice is saved as the launcher saves it |
| GUI | the top-bar card backend switch |

The plugin starts the card when the first connection asks for it. Choosing
another backend stops the card's process and leaves its store as it is.

## The command language

The launcher entry and the GUI module run the same lines. `HELP` lists them.

| Command | What it does |
| --- | --- |
| `STATUS` | mode, process, power, open handles, store, snapshots, the active backend |
| `SET [<name> <value>]` | show or change a setting: `mode`, `config`, `store`, `host`, `mkimage`, `vpcd`, `vpcd_reader`, `device`, `t1` |
| `START`, `STOP` | start `urdos-host` in the mode set; stop it by its own process |
| `RESET` | a warm reset; the new ATR |
| `FACTORY-RESET` | the pristine image written back over the store |
| `SNAPSHOT <name>`, `RESTORE <name>`, `SNAPSHOTS` | copies of the store file, taken between two commands |
| `CHECK [<config>]`, `BUILD [<config>]`, `INSPECT [<file>]`, `BUILDER [STOP]` | `urdos-build`'s check, build, view of a file, and its window |
| `BACKEND [<name>]` | show YggdraSIM's card backend, or switch it to `urdos`, `sim` or `reader` |
| `APDU <hex>` | one command APDU on a handle of its own |

A setting changed while the card runs takes effect after `STOP` and `START`.

## Working with shells

With the backend selected, a shell that opens its card through YggdraSIM's
card connection reaches the UrdOS card without a reader name. For example,
the SCP03 admin shell, with the ISD-A's key set of the image's configuration
in its `keys.ini` ([SCP03 Administration](scp03-administration.md)):

```bash
python -m SCP03 --cmd "AUTH-SD; APPS; LOGOUT; MANAGE-PROFILE; EXIT"
```

The shell reports `CONNECTED (UrdOS)`; `AUTH-SD` opens an SCP03 session to
the ISD-A, and `MANAGE-PROFILE` reads the eUICC's EID.

The handles of one process share the card: the first one powers it on, the
last one to close powers it off, and a second handle never resets the card
under the first.

!!! warning "One process per store in process mode"
    In `process` mode the card is a child of the YggdraSIM process that opened
    it. Two YggdraSIM processes started at once (a shell in one terminal, the
    GUI in another) each start their own `urdos-host` on the same store file.
    Run one at a time, or switch to `vpcd` mode, where one `urdos-host` behind
    the virtual reader serves every process.

`URDOS_YGGDRASIM_TRACE=<file>` appends every command and answer the plugin
passes, in hex, one exchange a line.

## Related pages

- [Plugin Contract: card backends](../internals/plugin-contract.md#card-backends)
- [Runtime Root](../reference/runtime-root.md)
- [Virtual Reader](virtual-reader.md)
- UrdOS: [the workstation card][urdos-workstation-card], [urdos-build][urdos-build]

--8<-- "site-docs/_includes/urdos-links.md"
