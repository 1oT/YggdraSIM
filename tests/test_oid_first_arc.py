# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Every OBJECT IDENTIFIER decoder and encoder of the tree against one set of vectors.

ITU-T X.690 (02/2021) §8.19.4 folds the first two components into one subidentifier, (X*40)+Y,
encoded in base 128 like the others (§8.19.2), so under arc 2 it spans two octets from Y = 48
on. Four decoders read the first octet as that whole subidentifier and the SAIP encoder wrote it
as one octet: the SGP.26 test SM-DP+ OID 2.999.10 ('88 37 0A') read as {3 16 55 10} in the
simulator, which then never granted an immediate enabling to that SM-DP+.
"""

from __future__ import annotations

import unittest

from SCP11.eim_local.engine.compact import _oid_contents
from SCP11.eim_local.psmo_builders import _encode_oid as psmo_encode_oid
from SCP11.shared.ber_tlv import decode_object_identifier
from SIMCARD.sgp import SgpLogic
from SIMCARD.utils import encode_oid_value
from Tools.Asn1TlvDecode.main import _decode_oid as decoder_decode_oid
from Tools.ProfilePackage.saip_asn1_decode import _decode_oid as saip_decode_oid
from Tools.ProfilePackage.saip_asn1_encode import _encode_oid_dotted_to_bytes
from Tools.ProfilePackage.shell import ProfilePackageShell

# (contents octets, dotted value). The first row is the EXAMPLE of X.690 (02/2021) §8.19:
# {2 999 3} has a first subidentifier of 1079 and encodes as '88 37 03'.
VALID = (
    ("883703", "2.999.3"),
    ("88370A", "2.999.10"),
    ("7F", "2.47"),
    ("8100", "2.48"),
    ("67811201020104", "2.23.146.1.2.1.4"),
    ("2B0601040181FD5987670A", "1.3.6.1.4.1.32473.999.10"),
    ("04007F", "0.4.0.127"),
    ("06", "0.6"),
    ("00", "0.0"),
)
# Contents that are no OBJECT IDENTIFIER: none at all, a leading '80' octet (§8.19.2: the fewest
# possible octets), a subidentifier cut off before its last octet.
MALFORMED = ("", "80", "8037", "0680", "88", "8837FF", "2B06018080")


def _simulator(contents: bytes) -> str | None:
    try:
        return SgpLogic._format_oid(contents) or None
    except ValueError:
        return None


def _saip_shell(contents: bytes) -> str | None:
    return ProfilePackageShell._decode_oid(object.__new__(ProfilePackageShell), contents)


def _shared(contents: bytes) -> str | None:
    try:
        return decode_object_identifier(contents)
    except ValueError:
        return None


DECODERS = {
    "SCP11.shared.ber_tlv.decode_object_identifier": _shared,
    "SIMCARD.sgp.SgpLogic._format_oid": _simulator,
    "Tools.ProfilePackage.saip_asn1_decode._decode_oid": saip_decode_oid,
    "Tools.ProfilePackage.shell.ProfilePackageShell._decode_oid": _saip_shell,
    "Tools.Asn1TlvDecode.main._decode_oid": decoder_decode_oid,
}
ENCODERS = {
    "SIMCARD.utils.encode_oid_value": encode_oid_value,
    "SCP11.eim_local.psmo_builders._encode_oid": psmo_encode_oid,
    "SCP11.eim_local.engine.compact._oid_contents": _oid_contents,
    "Tools.ProfilePackage.saip_asn1_encode._encode_oid_dotted_to_bytes": _encode_oid_dotted_to_bytes,
}


class DecoderTests(unittest.TestCase):
    def test_every_decoder_reads_the_first_subidentifier_whole(self) -> None:
        for name, decode in DECODERS.items():
            for contents, dotted in VALID:
                with self.subTest(decoder=name, contents=contents):
                    self.assertEqual(decode(bytes.fromhex(contents)), dotted)

    def test_every_decoder_refuses_what_is_no_object_identifier(self) -> None:
        for name, decode in DECODERS.items():
            for contents in MALFORMED:
                with self.subTest(decoder=name, contents=contents):
                    self.assertIsNone(decode(bytes.fromhex(contents)))

    def test_the_simulator_reads_no_contents_as_no_oid(self) -> None:
        # An empty defaultSmdpOid clears the stored one, as it did before the decoder moved.
        self.assertEqual(SgpLogic._format_oid(b""), "")

    def test_the_decoder_shows_an_oid_in_a_tlv_tree(self) -> None:
        from Tools.Asn1TlvDecode.main import decode_bytes

        item = decode_bytes(bytes.fromhex("0603883703"))["items"][0]
        self.assertEqual(item["decoded"], "2.999.3")


class EncoderTests(unittest.TestCase):
    def test_every_encoder_writes_the_first_subidentifier_in_base_128(self) -> None:
        for name, encode in ENCODERS.items():
            for contents, dotted in VALID:
                with self.subTest(encoder=name, dotted=dotted):
                    self.assertEqual(encode(dotted).hex().upper(), contents)

    def test_every_value_reads_back_through_every_decoder(self) -> None:
        for dotted in ("2.999.10", "2.16383.1", "2.48.0", "1.39.128", "0.39"):
            for encoder_name, encode in ENCODERS.items():
                contents = encode(dotted)
                for decoder_name, decode in DECODERS.items():
                    with self.subTest(encoder=encoder_name, decoder=decoder_name, dotted=dotted):
                        self.assertEqual(decode(contents), dotted)


if __name__ == "__main__":
    unittest.main()
