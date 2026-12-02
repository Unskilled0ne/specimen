import struct

import pytest

from specimen import static
from tests.conftest import FIXTURES


def test_hashes_and_type_of_script():
    data = (FIXTURES / "dropper.sh").read_bytes()
    report = static.analyse(data)
    assert report.file_type == "script"
    assert len(report.sha256) == 64 and len(report.md5) == 32
    assert report.script["multi_arch_dropper"] is True
    assert {"arm", "mips", "mpsl", "x86"} <= set(report.script["architectures_referenced"])
    assert "http://203.0.113.50/stage2.sh" in report.indicators["urls"]


def test_documentation_and_private_ips_are_not_indicators():
    report = static.analyse(b"connect 10.0.0.1 192.168.1.1 203.0.113.9 8.8.8.8:53 1.2.3")
    assert report.indicators["ipv4"] == ["8.8.8.8:53"]


@pytest.mark.parametrize(
    "noise",
    [b"data.rel.ro", b"glibc.malloc.check", b"libc.so.6", b"config.json", b"http://www.debian.org/Bugs/", b"arm.exidx"],
)
def test_toolchain_strings_are_not_domains(noise):
    report = static.analyse(b"\x00" + noise + b"\x00")
    assert report.indicators["domains"] == []
    assert report.indicators["urls"] == []


def test_real_looking_c2_domain_and_wallet_are_extracted():
    wallet = b"4" + b"A" + b"1" * 93
    data = b"\x00cnc.badbot.xyz\x00stratum+tcp://pool.minexmr.su:4444\x00" + wallet + b"\x00"
    ind = static.analyse(data).indicators
    assert "cnc.badbot.xyz" in ind["domains"]
    assert "pool.minexmr.su" in ind["domains"]
    assert ind["monero_wallets"] == [wallet.decode()]


@pytest.mark.parametrize(
    "blob",
    [
        b"\x7fELF",
        b"\x7fELF" + b"\xff" * 60,
    ],
)
def test_malformed_elf_never_raises(blob):
    report = static.analyse(blob)
    assert report.file_type == "elf"
    assert report.elf is None
    assert any("ELF" in note for note in report.notes)


def test_header_only_elf_is_flagged_as_section_less():
    blob = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HHI", 2, 0x3E, 1) + b"\x00" * 200
    report = static.analyse(blob)
    assert report.elf["arch"] == "x86_64"
    assert "no section headers: sections removed or packed" in report.notes


def test_upx_marker_sets_packed():
    report = static.analyse(b"\x7fELF" + b"\x00" * 100 + b"UPX!" + b"\x00" * 100)
    assert report.packed is True


@pytest.mark.sandbox
@pytest.mark.parametrize(
    ("arch", "expected", "qemu"),
    [
        ("x86_64", "x86_64", None),
        ("arm", "arm", "qemu-arm"),
        ("mips", "mips", "qemu-mips"),
    ],
)
def test_elf_architecture_detection(samples, arch, expected, qemu):
    report = static.analyse(samples[arch].read_bytes())
    assert report.elf["arch"] == expected
    assert report.elf["qemu"] == qemu
    assert report.elf["static"] is True
    assert report.elf["stripped"] is True
