# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""EF.PNN content read and written whole by the SAIP decoded editor.

3GPP TS 31.102 v19.5 §4.2.58 (and TS 51.011 v4.15 §10.3.41 under DF.GSM):
each record holds its Network Name objects and then unused 'FF' bytes. A
profile may carry the whole linear fixed file in one fillFileContent, so
the reader steps over the 'FF' bytes between records, and the round-trip
encoder refuses to rebuild several records from one name pair.
"""

from __future__ import annotations

import unittest

from Tools.ProfilePackage.saip_asn1_decode import _decode_pnn_record
from Tools.ProfilePackage.saip_asn1_encode import RoundtripEncoderError, encode_ef_pnn_record

# "1oT" GSM 7-bit packed, and the same name written one ASCII byte per
# character (what a handset shows as "1ÜQ").
_PACKED = "430483B13715" + "450483B13715"
_UNPACKED = "430480316F54" + "450480316F54"


def _record(objects: str, size: int = 40) -> str:
    return objects + "FF" * (size - len(objects) // 2)


class PnnRecordCodecTests(unittest.TestCase):
    def test_reads_every_record_of_a_whole_file(self) -> None:
        decoded = _decode_pnn_record(_record(_PACKED) * 8)
        self.assertEqual([item["tag"] for item in decoded["items"]], ["43", "45"] * 8)
        self.assertEqual(decoded["fullName"], "1oT")

    def test_unused_records_and_tail_are_skipped(self) -> None:
        decoded = _decode_pnn_record(_record(_PACKED) + "FF" * 40)
        self.assertEqual([item["tag"] for item in decoded["items"]], ["43", "45"])
        self.assertEqual(_decode_pnn_record("FF" * 40)["items"], [])

    def test_truncated_object_is_reported(self) -> None:
        items = _decode_pnn_record("FF" * 4 + "4304803131")["items"]
        self.assertIn("parseErrorOffset", items[-1])

    def test_whole_file_edit_is_refused(self) -> None:
        whole = _record(_UNPACKED) * 8
        with self.assertRaises(RoundtripEncoderError) as caught:
            encode_ef_pnn_record(
                {"_ygg_original_hex": whole, "fullName": "1oT", "shortName": "1oT"},
                target_length=320,
            )
        self.assertIn("8 records", str(caught.exception))

    def test_whole_file_unchanged_is_kept(self) -> None:
        whole = _record(_UNPACKED) * 8
        encoded = encode_ef_pnn_record(
            {"_ygg_original_hex": whole, "fullName": "1ÜQ", "shortName": "1ÜQ"},
            target_length=320,
        )
        self.assertEqual(encoded.hex().upper(), whole)

    def test_one_record_is_written_packed(self) -> None:
        encoded = encode_ef_pnn_record(
            {"_ygg_original_hex": _record(_UNPACKED), "fullName": "1oT", "shortName": "1oT"},
            target_length=40,
        )
        self.assertEqual(encoded.hex().upper(), _record(_PACKED))


if __name__ == "__main__":
    unittest.main()
