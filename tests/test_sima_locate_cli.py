# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Command line of the PEStatus offset locator (the ``sima`` alias)."""

from __future__ import annotations

import io

import pytest

from SCP11.shared import sima_locate_cli
from SCP11.shared.sima_locate_cli import Located, describe, entries_from_answer, main
from SCP11.shared.sima_locator import outline_profile_package
from tests.sima_locator_support import END, FDN_LINK, GFM, HEADER, PACKAGE, pe_header, span_in, tlv


def euicc_response(identification: int, offset: int, status: int = 3) -> bytes:
    pe_status = tlv("80", bytes([status])) + tlv("81", bytes([identification])) + tlv("83", bytes([offset]))
    return tlv("30", tlv("A0", tlv("30", pe_status)) + tlv("81"))


def gfm_value_start() -> int:
    return 3 if GFM[1] == 0x81 else 2


@pytest.fixture(scope="module")
def schema():
    return pytest.importorskip("pySim.esim.saip").asn1


@pytest.fixture(autouse=True)
def no_clipboard(monkeypatch):
    monkeypatch.setattr(sima_locate_cli, "_clipboard_text", lambda: "")


def test_answer_as_euicc_response_hex() -> None:
    entries, summary = entries_from_answer(euicc_response(11, 40).hex().upper())
    assert entries == [Located(11, 40, "bad-values(3)")]
    assert "identification=11 offset=40" in summary


def test_answer_as_spaced_hex_and_inside_a_log_line() -> None:
    raw = euicc_response(7, 17).hex().upper()
    spaced = " ".join(raw[index:index + 2] for index in range(0, len(raw), 2))
    assert entries_from_answer(spaced)[0] == [Located(7, 17, "bad-values(3)")]
    line = f"[*] cleanup (LoadBoundProfilePackage failed: simaResponse={raw} [30(len=15) -> ...])"
    assert entries_from_answer(line)[0] == [Located(7, 17, "bad-values(3)")]


def test_answer_as_named_fields_or_two_numbers() -> None:
    assert entries_from_answer("peStatus[0].status=bad-values(3) identification=7 offset=17")[0] == [
        Located(7, 17, "bad-values(3)")
    ]
    assert entries_from_answer("7 17")[0] == [Located(7, 17, "status not given")]
    assert entries_from_answer("header 40")[0] == [Located(None, 40, "status not given")]
    assert entries_from_answer("offset=40")[0] == [Located(None, 40, "status not given")]


@pytest.mark.parametrize("text", ["", "30", "3005", "30FF00", "300381", "hello", "7"])
def test_answer_without_an_offset_is_refused(text: str) -> None:
    with pytest.raises(ValueError):
        entries_from_answer(text)


def test_ok_answer_has_no_offset_to_place() -> None:
    ok = tlv("30", tlv("A0", tlv("30", tlv("80", b"\x00"))))
    with pytest.raises(ValueError, match="no PEStatus offset"):
        entries_from_answer(ok.hex())


def test_describe_reads_both_offset_frames(schema) -> None:
    outlines = outline_profile_package(PACKAGE, schema)
    fdn_start, _fdn_end = span_in(GFM, FDN_LINK)
    shift = gfm_value_start()

    lines = describe(PACKAGE, outlines, Located(11, fdn_start - shift, "bad-values(3)"))

    text = "\n".join(lines)
    assert lines[0].startswith("simaResponseLocation=PE identification 11 = TLV[2] genericFileManagement")
    assert "counted from the PE's first byte (its tag):" in text
    assert f"counted from the PE's value (offset + {shift}, the PE's tag and length):" in text
    value_frame = text.split("counted from the PE's value")[1]
    assert f"startsAt=fileManagementCMD[0][2].createFCP (fileID 6F3B, linkPath 7FFF/6F3B, in 7F10) bytes[{fdn_start}:" in value_frame
    assert f"at octets: {FDN_LINK.hex().upper()}" in value_frame


def test_located_pin_value_is_masked(schema) -> None:
    pin = tlv(
        "A2",
        pe_header(5) + tlv("A1", tlv("A0", tlv("30", tlv("80", b"\x01") + tlv("81", b"1234\xff\xff\xff\xff")))),
    )
    package = HEADER + GFM + pin + END
    outlines = outline_profile_package(package, schema)
    value_at = pin.find(b"1234") - 2

    lines = describe(package, outlines, Located(5, value_at, "bad-values(3)"))

    text = "\n".join(lines)
    assert "PE identification 5 = TLV[3] pinCodes" in text
    assert "masked (PIN / PUK value)" in text
    assert "31323334" not in text


def test_located_puk_value_is_masked_whatever_its_path(schema) -> None:
    puk = tlv("A3", pe_header(2) + tlv("A1", tlv("30", tlv("80", b"\x01") + tlv("81", b"87654321"))))
    package = HEADER + GFM + puk + END
    outlines = outline_profile_package(package, schema)

    lines = describe(package, outlines, Located(2, puk.find(b"8765") - 2, "bad-values(3)"))

    text = "\n".join(lines)
    assert "pukCodes" in text
    assert "3837363534333231" not in text
    assert "masked (PIN / PUK value)" in text


def test_shared_pin_file_path_is_shown(schema) -> None:
    shared = tlv("A2", pe_header(8) + tlv("A1", tlv("81", bytes.fromhex("7F10"))))
    package = HEADER + GFM + shared + END
    outlines = outline_profile_package(package, schema)

    lines = describe(package, outlines, Located(8, 9, "invalid-request-format(5)"))

    text = "\n".join(lines)
    assert "startsAt=pinCodes.filePath" in text
    assert "at octets: 81027F10" in text


def test_main_reads_a_hex_file_with_a_byte_order_mark(tmp_path, capsys) -> None:
    profile = tmp_path / "profile.txt"
    profile.write_text(chr(0xFEFF) + PACKAGE.hex().upper() + "\n", encoding="utf-8")

    assert main([str(profile), euicc_response(11, 40).hex()]) == 0

    out = capsys.readouterr().out
    assert f"profile: {profile}, {len(PACKAGE)} octets, 3 PEs" in out
    assert "PE identification 11 = TLV[2] genericFileManagement" in out


def test_main_reads_der_and_package_hex(tmp_path, capsys) -> None:
    profile = tmp_path / "profile.der"
    profile.write_bytes(PACKAGE)
    assert main([str(profile), "11", "40"]) == 0
    assert main([PACKAGE.hex(), "11", "40"]) == 0
    out = capsys.readouterr().out
    assert "profile: <hex>" in out


def test_main_takes_the_answer_from_stdin(tmp_path, capsys, monkeypatch) -> None:
    profile = tmp_path / "profile.der"
    profile.write_bytes(PACKAGE)
    monkeypatch.setattr("sys.stdin", io.StringIO(f"simaResponse={euicc_response(11, 40).hex()}\n"))

    assert main([str(profile)]) == 0

    assert "answer read from stdin" in capsys.readouterr().out


def test_main_without_profile_decodes_the_answer_only(capsys) -> None:
    assert main([euicc_response(7, 17).hex()]) == 0
    assert "PE identification 7: status=bad-values(3) offset=17 (give the profile to locate it)" in capsys.readouterr().out


def test_main_refuses_what_is_not_a_package(tmp_path, capsys) -> None:
    other = tmp_path / "profile.varder"
    other.write_text("value1 ProfileElement ::= header : { }", encoding="utf-8")
    assert main([str(other), "7", "17"]) == 1
    assert "is not an unprotected profile package" in capsys.readouterr().err


def test_main_refuses_an_answer_it_cannot_read(capsys, monkeypatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert main([]) == 2
    assert main(["xyz"]) == 1


def test_overlong_argument_is_not_taken_for_a_file(capsys) -> None:
    assert main(["A" * 5000, "7", "17"]) == 1
