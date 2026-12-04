"""Tests for RFC 6962 binary CT log entry parsing (both x509_entry and precert_entry)."""

import base64
import datetime
import struct

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from patroli.discovery.ct_poller import (
    format_c2sp_tile_path,
    parse_ct_entry_domains,
    parse_static_ct_data_tile,
)


def _build_test_cert_der(cn: str, sans: list[str]) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),
            critical=False,
        )
    )
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


def test_parse_rfc6962_x509_entry() -> None:
    der = _build_test_cert_der("slotgacor88.xyz", ["slotgacor88.xyz", "*.maxwin777.site"])
    # MerkleTreeLeaf: version(0), leaf_type(0), timestamp(8 bytes), entry_type(0=x509), uint24 len + DER
    leaf = struct.pack("!BBQH", 0, 0, 1730000000000, 0) + len(der).to_bytes(3, "big") + der
    domains = parse_ct_entry_domains(base64.b64encode(leaf).decode("ascii"), "")
    assert "slotgacor88.xyz" in domains
    assert "maxwin777.site" in domains


def test_parse_rfc6962_precert_entry() -> None:
    der = _build_test_cert_der("brimo-verif.xyz", ["brimo-verif.xyz", "www.brimo-verif.xyz"])
    # MerkleTreeLeaf entry_type=1 (precert), full precert DER placed in extra_data with 3-byte length prefix
    leaf = struct.pack("!BBQH", 0, 0, 1730000000000, 1) + (b"\x00" * 35)
    extra = len(der).to_bytes(3, "big") + der
    domains = parse_ct_entry_domains(
        base64.b64encode(leaf).decode("ascii"),
        base64.b64encode(extra).decode("ascii"),
    )
    assert domains == ["brimo-verif.xyz", "www.brimo-verif.xyz"]


def test_c2sp_tile_path_and_static_ct_data_tile() -> None:
    assert format_c2sp_tile_path(0) == "000"
    assert format_c2sp_tile_path(42) == "042"
    assert format_c2sp_tile_path(6391147) == "x006/x391/147"
    assert format_c2sp_tile_path(1234, partial_width=50) == "x001/234.p/50"

    der1 = _build_test_cert_der("raja-slot88.pages.dev", ["raja-slot88.pages.dev"])
    der2 = _build_test_cert_der("danakaget-klaim.xyz", ["danakaget-klaim.xyz"])

    # Entry 0: x509_entry (ts + type=0 + uint24 cert + uint16 ext=0 + uint16 fp=0)
    e0 = struct.pack("!QH", 1796381261224, 0) + len(der1).to_bytes(3, "big") + der1 + struct.pack("!HH", 0, 0)
    # Entry 1: precert_entry (ts + type=1 + 32B hash + uint24 tbs=4 + uint16 ext=0 + uint24 precert + uint16 fp=0)
    e1 = (
        struct.pack("!QH", 1796381261225, 1)
        + (b"\xaa" * 32)
        + (4).to_bytes(3, "big")
        + b"TEST"
        + struct.pack("!H", 0)
        + len(der2).to_bytes(3, "big")
        + der2
        + struct.pack("!H", 0)
    )
    parsed = parse_static_ct_data_tile(e0 + e1)
    assert parsed == [["raja-slot88.pages.dev"], ["danakaget-klaim.xyz"]]
