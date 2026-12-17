# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Copy and paste of PE-GenericFileManagement files between profiles.

A clip holds one file created by a PE-GFM (an EF, or a DF with every file a
PE-GFM of the same profile creates below it) as the createFCP and fill
commands of each file (TCA SAIP v3.4.1 §8.3.5). Paths in a clip are relative
to the copied DF, so a clip does not depend on the source profile's ADF
temporary file IDs (§8.3.2 Fcp.fileID); the destination DF is chosen at
paste time.

Pasting emits one FileManagement: a filePath before the first file and before
every file whose DF is not the one the previous filePath selected. A created
DF is not relied on as the current DF (§8.3.5 selects it automatically), so a
paste reads the same to a reader that does not follow that rule.
"""

from __future__ import annotations

import re
from typing import Any, Callable

CLIP_KEY = "__ygg_gfm_clip__"
CLIP_SCHEMA = "ygg.gfm_clip.v1"

# The FileManagement CHOICE of TCA SAIP v3.4.1 §8.3.5 has four members; a
# clip carries the three that belong to one file, the filePath is generated.
_FILE_OPCODE = "createFCP"
_FILL_OPCODES = ("fillFileOffset", "fillFileContent")
# filePath [0] OCTET STRING (SIZE (0..8)), §8.3.5: at most four FIDs below the MF.
MAX_PATH_HOPS = 4
MAX_CLIP_FILES = 4096
MAX_CLIP_COMMANDS = 65536
_CONTAINER_KINDS = frozenset({"df", "adf", "mf"})
_FID_RE = re.compile(r"^[0-9A-F]{4}$")


class GfmClipError(ValueError):
    """A clip that cannot be built, read or pasted as asked."""


def _hex(value: Any) -> str:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex().upper()
    return ""


def _chain(text: Any) -> list[str]:
    return [seg for seg in str(text or "").split("/") if seg]


def _under(chain: list[str], root: list[str]) -> list[str] | None:
    """The hops of ``chain`` below ``root``, or None when it is not below it."""
    if len(chain) < len(root) or chain[:len(root)] != root:
        return None
    return chain[len(root):]


def build_clip(
    rows: list[dict[str, Any]],
    sections: dict[str, Any],
    *,
    section_key: str,
    field_path: str,
    jsonify: Callable[[Any], Any],
) -> dict[str, Any]:
    """Build the clip of one PE-GFM file from the package's file rows.

    ``rows`` are the package rows of the file-system tree, in package order
    (``fid_chain``, ``parent_path``, ``kind``, ``source``,
    ``section_key`` and ``field_path``); the commands are read from the
    document ``sections`` at that address. A DF takes
    every file a PE-GFM creates below it, whichever PE-GFM that is; a file a
    template PE creates there is named in ``skipped`` and not copied.
    """
    root = None
    for row in rows:
        if row.get("section_key") == section_key and row.get("field_path") == field_path:
            root = row
            break
    if root is None:
        raise GfmClipError(f"no file at {section_key}::{field_path}.")
    if root.get("source") != "gfm":
        raise GfmClipError(
            f"{section_key}::{field_path} is created by a template PE; only files a "
            "PE-GenericFileManagement creates can be copied."
        )
    kind = str(root.get("kind") or "")
    if kind in ("adf", "mf"):
        raise GfmClipError(
            f"an {kind.upper()} cannot be copied: its fileID is a temporary file ID that has "
            "to be unique within a profile (TCA SAIP v3.4.1 §8.3.2), and the files below it "
            "are addressed by it. Copy a DF or EF inside it instead."
        )
    root_chain = _chain(root.get("fid_chain"))
    if any(seg.startswith("MALFORMED:") for seg in root_chain):
        raise GfmClipError("the file sits behind a malformed filePath and cannot be copied.")
    files: list[dict[str, Any]] = []
    skipped: list[str] = []
    for row in rows:
        if row is root:
            files.append(_clip_file(row, None, sections, jsonify))
            continue
        if kind not in _CONTAINER_KINDS:
            continue
        rel = _under(_chain(row.get("parent_path")), root_chain)
        if rel is None:
            continue
        if row.get("source") != "gfm":
            skipped.append(str(row.get("fid_chain") or ""))
            continue
        files.append(_clip_file(row, rel, sections, jsonify))
    # The root comes first: a DF's files may sit in a PE-GFM before the one
    # that creates it only in a malformed profile, which pastes as written.
    files.sort(key=lambda item: 0 if item["parent"] is None else 1)
    return {
        CLIP_KEY: CLIP_SCHEMA,
        "root": {
            "file_id": files[0]["file_id"],
            "kind": kind,
            "name": str(root.get("friendly_name") or ""),
            "source_parent": str(root.get("parent_path") or ""),
        },
        "files": files,
        "skipped": skipped,
    }


_FIELD_PATH_RE = re.compile(r"^fileManagementCMD\[(\d+)\]\[(\d+)\]$")


def _opcode(entry: Any) -> str:
    if isinstance(entry, (tuple, list)) and len(entry) == 2 and isinstance(entry[0], str):
        return entry[0]
    return ""


def _clip_file(
    row: dict[str, Any],
    rel: list[str] | None,
    sections: dict[str, Any],
    jsonify: Callable[[Any], Any],
) -> dict[str, Any]:
    where = f"{row.get('section_key')}::{row.get('field_path')}"
    match = _FIELD_PATH_RE.match(str(row.get("field_path") or ""))
    section = sections.get(str(row.get("section_key") or ""))
    fmc = section.get("fileManagementCMD") if isinstance(section, dict) else None
    if match is None or not isinstance(fmc, list):
        raise GfmClipError(f"{where} is not a PE-GFM file address.")
    t_index, c_index = int(match.group(1)), int(match.group(2))
    transaction = fmc[t_index] if t_index < len(fmc) else None
    if not isinstance(transaction, list) or c_index >= len(transaction):
        raise GfmClipError(f"{where} is past the end of its PE.")
    head = transaction[c_index]
    fcp = head[1] if _opcode(head) == _FILE_OPCODE else None
    if not isinstance(fcp, dict):
        raise GfmClipError(f"{where} is no createFCP.")
    commands: list[list[Any]] = [[_FILE_OPCODE, jsonify(fcp)]]
    # TCA SAIP v3.4.1 §8.3.5: the fill commands after a createFCP write that EF.
    for entry in transaction[c_index + 1:]:
        if _opcode(entry) not in _FILL_OPCODES:
            break
        commands.append([entry[0], jsonify(entry[1])])
    return {
        "parent": rel,
        "file_id": _hex(fcp.get("fileID")),
        "kind": str(row.get("kind") or ""),
        "name": str(row.get("friendly_name") or ""),
        "commands": commands,
    }


def read_clip(
    clip: Any,
    *,
    dejsonify: Callable[[Any], Any],
    fcp_members: frozenset[str],
    proprietary_members: frozenset[str],
) -> dict[str, Any]:
    """Check an untrusted clip and return it with pySim values.

    Each file is one createFCP and its fill commands; Fcp members are checked
    against the compiled set (the encoder drops a key it does not know), the
    fileID against the file's own, and a file's DF against the DFs the clip
    creates before it.
    """
    if not isinstance(clip, dict) or clip.get(CLIP_KEY) != CLIP_SCHEMA:
        raise GfmClipError(f"not a GFM clip (expected {CLIP_KEY} = {CLIP_SCHEMA}).")
    raw_files = clip.get("files")
    if not isinstance(raw_files, list) or not raw_files:
        raise GfmClipError("the clip holds no files.")
    if len(raw_files) > MAX_CLIP_FILES:
        raise GfmClipError(f"the clip holds {len(raw_files)} files; at most {MAX_CLIP_FILES}.")
    # () is the copied DF itself; a file under an EF root is refused.
    containers: set[tuple[str, ...]] = set()
    files: list[dict[str, Any]] = []
    command_total = 0
    for index, raw in enumerate(raw_files):
        where = f"file {index}"
        if not isinstance(raw, dict):
            raise GfmClipError(f"{where} is not an object.")
        parent = raw.get("parent")
        if index == 0:
            if parent is not None:
                raise GfmClipError("the first file of a clip is the copied file and has no parent.")
        else:
            if not isinstance(parent, list) or not all(
                isinstance(hop, str) and _FID_RE.match(hop) for hop in parent
            ):
                raise GfmClipError(f"{where}: parent must be a list of 4-digit upper-case FIDs.")
            if tuple(parent) not in containers:
                raise GfmClipError(
                    f"{where}: its DF {'/'.join(parent) or '(the copied DF)'} is not created "
                    "earlier in the clip."
                )
        commands = raw.get("commands")
        if not isinstance(commands, list) or not commands:
            raise GfmClipError(f"{where}: no commands.")
        command_total += len(commands)
        if command_total > MAX_CLIP_COMMANDS:
            raise GfmClipError(f"the clip holds more than {MAX_CLIP_COMMANDS} commands.")
        decoded: list[tuple[str, Any]] = []
        for position, command in enumerate(commands):
            if not isinstance(command, list) or len(command) != 2 or not isinstance(command[0], str):
                raise GfmClipError(f"{where} command {position}: expected [opcode, value].")
            opcode = command[0]
            expected = (_FILE_OPCODE,) if position == 0 else _FILL_OPCODES
            if opcode not in expected:
                raise GfmClipError(
                    f"{where} command {position}: {opcode!r} where {' or '.join(expected)} belongs."
                )
            try:
                value = dejsonify(command[1])
            except Exception as error:
                raise GfmClipError(f"{where} command {position}: {error}") from error
            decoded.append((opcode, _checked_value(opcode, value, f"{where} command {position}",
                                                   fcp_members, proprietary_members)))
        fcp = decoded[0][1]
        file_id = _hex(fcp.get("fileID"))
        if not _FID_RE.match(file_id) or file_id != str(raw.get("file_id") or "").upper():
            raise GfmClipError(f"{where}: createFCP fileID {file_id or '(none)'} is not the file's.")
        kind = str(raw.get("kind") or "")
        if index == 0 and kind in ("adf", "mf"):
            raise GfmClipError(f"a clip cannot paste an {kind.upper()}.")
        if kind in _CONTAINER_KINDS:
            containers.add(tuple(parent) + (file_id,) if index else ())
        files.append({
            "parent": None if index == 0 else list(parent),
            "file_id": file_id,
            "kind": kind,
            "name": str(raw.get("name") or ""),
            "commands": decoded,
        })
    root = clip.get("root") if isinstance(clip.get("root"), dict) else {}
    return {
        "files": files,
        "source_parent": str(root.get("source_parent") or ""),
        "skipped": [str(item) for item in clip.get("skipped") or [] if isinstance(item, str)],
    }


def _checked_value(
    opcode: str,
    value: Any,
    where: str,
    fcp_members: frozenset[str],
    proprietary_members: frozenset[str],
) -> Any:
    if opcode == "fillFileOffset":
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFFFF:
            raise GfmClipError(f"{where}: fillFileOffset is a UInt16 (TCA SAIP v3.4.1 §8.3.5).")
        return value
    if opcode == "fillFileContent":
        if not isinstance(value, (bytes, bytearray)):
            raise GfmClipError(f"{where}: fillFileContent is an OCTET STRING.")
        return bytes(value)
    if not isinstance(value, dict):
        raise GfmClipError(f"{where}: createFCP is an Fcp SEQUENCE.")
    unknown = sorted(set(value) - fcp_members)
    if unknown:
        raise GfmClipError(f"{where}: Fcp has no member {', '.join(unknown)} (TCA SAIP v3.4.1 §8.3.2).")
    for key, item in value.items():
        if key == "proprietaryEFInfo":
            if not isinstance(item, dict):
                raise GfmClipError(f"{where}: proprietaryEFInfo is a SEQUENCE.")
            extra = sorted(set(item) - proprietary_members)
            if extra:
                raise GfmClipError(f"{where}: ProprietaryInfo has no member {', '.join(extra)}.")
            if not all(isinstance(v, (bytes, bytearray)) for v in item.values()):
                raise GfmClipError(f"{where}: proprietaryEFInfo members are OCTET STRINGs.")
            continue
        if not isinstance(item, (bytes, bytearray)):
            raise GfmClipError(f"{where}: Fcp {key} is an OCTET STRING.")
    return value


def plan_paste(
    files: list[dict[str, Any]],
    *,
    dest_hops: list[str],
    root_file_id: str = "",
) -> dict[str, Any]:
    """The FileManagement commands that create ``files`` in the DF ``dest_hops``.

    ``dest_hops`` is the destination DF as filePath hops below the MF (an ADF
    by its temporary file ID). ``root_file_id`` gives the copied file another
    fileID. Returns the commands and, per file, the hops of its DF.
    """
    if root_file_id:
        root_file_id = root_file_id.upper()
        if not _FID_RE.match(root_file_id) or root_file_id in ("3F00", "FFFF"):
            raise GfmClipError(f"file ID {root_file_id!r} is not a 2-byte file ID that can be created.")
    root_fid = root_file_id or files[0]["file_id"]
    root_hops = list(dest_hops) + [root_fid]
    commands: list[tuple[str, Any]] = []
    placed: list[dict[str, Any]] = []
    current: list[str] | None = None
    for index, item in enumerate(files):
        parent = list(dest_hops) if index == 0 else root_hops + list(item["parent"])
        if len(parent) > MAX_PATH_HOPS:
            raise GfmClipError(
                f"{item['name'] or item['file_id']} would sit {len(parent)} DFs below the MF; "
                f"filePath holds at most {MAX_PATH_HOPS} file IDs (TCA SAIP v3.4.1 §8.3.5)."
            )
        if parent != current:
            commands.append(("filePath", bytes.fromhex("".join(parent))))
            current = parent
        command_list = list(item["commands"])
        fcp = dict(command_list[0][1])
        fid = item["file_id"]
        if index == 0 and root_file_id:
            fcp["fileID"] = bytes.fromhex(root_fid)
            fid = root_fid
        commands.append(("createFCP", fcp))
        commands.extend(command_list[1:])
        if item["kind"] in _CONTAINER_KINDS:
            # Created and selected (§8.3.5); the next file gets its own filePath.
            current = None
        placed.append({"parent": parent, "file_id": fid, "kind": item["kind"], "name": item["name"],
                       "fcp": fcp})
    return {"commands": commands, "placed": placed}


def reference_notes(placed: list[dict[str, Any]], *, moved: bool) -> list[str]:
    """What a pasted file still points at in the profile it came from.

    TCA SAIP v3.4.1 §8.3.2: securityAttributesReferenced names an EF.ARR
    record (a one-octet form takes '2F06' for files directly under the MF
    and '6F06' elsewhere), pinStatusTemplateDO the PINs of a DF, and
    linkPath the file a link file shares.
    """
    notes: list[str] = []
    arr = [p for p in placed if "securityAttributesReferenced" in p["fcp"]]
    if arr:
        notes.append(
            f"{len(arr)} pasted file(s) keep securityAttributesReferenced: the EF.ARR records "
            "they name are this profile's now; check them."
        )
        if moved and any(len(bytes(p["fcp"]["securityAttributesReferenced"])) == 1 for p in arr):
            notes.append(
                "a one-octet securityAttributesReferenced takes EF.ARR '2F06' directly under the "
                "MF and '6F06' elsewhere (TCA SAIP v3.4.1 §8.3.2); the files moved DF, so check "
                "which EF.ARR they read now."
            )
    pins = [p for p in placed if "pinStatusTemplateDO" in p["fcp"]]
    if pins:
        notes.append(
            f"{len(pins)} pasted DF(s) keep pinStatusTemplateDO: the key references must name "
            "PINs this profile defines."
        )
    for p in placed:
        link = p["fcp"].get("linkPath")
        if link:
            notes.append(
                f"{p['name'] or p['file_id']} links to {bytes(link).hex().upper()}, a path of "
                "the source profile: check it exists here."
            )
    return notes


__all__ = [
    "CLIP_KEY",
    "CLIP_SCHEMA",
    "GfmClipError",
    "MAX_PATH_HOPS",
    "build_clip",
    "plan_paste",
    "read_clip",
    "reference_notes",
]
