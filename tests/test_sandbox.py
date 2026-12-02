"""Detonate the benign samples for real and check both detection and containment."""

import time

import pytest

from specimen import analyzer, sandbox

pytestmark = pytest.mark.sandbox


def test_docker_command_enforces_isolation():
    command = " ".join(sandbox.docker_command("/s", "native", 10, "img", "n"))
    for flag in (
        "--network none",
        "--read-only",
        "--cap-drop ALL",
        "--security-opt no-new-privileges",
        "--pids-limit 128",
        "--memory 256m",
        "--user 65534:65534",
        "/s:/in/sample:ro",
    ):
        assert flag in command


@pytest.mark.parametrize("arch", ["x86_64", "arm", "mips"])
def test_beacon_behaviour_on_each_architecture(sandbox_image, samples, arch):
    report = analyzer.analyse_file(samples[arch], seconds=15)
    beh = report["behavior"]
    assert report["detonation"]["error"] is None
    assert beh["network"][0]["ip"] == "198.51.100.23"
    assert beh["network"][0]["port"] == 6667
    assert (
        "ENETUNREACH" in beh["network"][0]["result"]
        or "101" in beh["network"][0]["result"]
        or "128" in beh["network"][0]["result"]
    )
    assert "[kworker/0:1]" in beh["renamed_to"]
    techniques = {t["id"] for t in report["techniques"]}
    assert {"T1036.005", "T1070.004", "T1053.003", "T1049", "T1082", "T1071"} <= techniques
    assert report["verdict"] == "malicious"


def test_persistence_attempts_fail_on_read_only_root(sandbox_image, samples):
    beh = analyzer.analyse_file(samples["x86_64"], seconds=15)["behavior"]
    cron = [f for f in beh["files_written"] if f["path"].startswith("/etc/cron.d")]
    assert cron and "EROFS" in cron[0]["result"]


def test_dropper_script_reveals_downloads_and_persistence(sandbox_image, samples):
    report = analyzer.analyse_file(samples["dropper"], seconds=15)
    beh = report["behavior"]
    assert "http://203.0.113.50/bins/specimen.mips" in beh["downloads"]
    assert len([u for u in beh["downloads"] if "/bins/" in u]) == 8
    techniques = {t["id"] for t in report["techniques"]}
    assert {"T1105", "T1059.004", "T1053.003", "T1098.004", "T1562.004", "T1070.004", "T1222.002"} <= techniques


def test_fork_bomb_is_contained(sandbox_image, tmp_path):
    bomb = tmp_path / "bomb.sh"
    bomb.write_text("#!/bin/sh\nb(){ b | b & }; b\n")
    started = time.monotonic()
    result = sandbox.detonate(str(bomb), "script", seconds=5)
    assert time.monotonic() - started < 40
    assert result.error is None or "did not stop" not in result.error


def test_sample_cannot_reach_the_network(sandbox_image, tmp_path):
    probe = tmp_path / "probe.sh"
    probe.write_text(
        "#!/bin/sh\nexec 3<>/dev/tcp/1.1.1.1/53 2>/dev/null && echo CONNECTED || echo BLOCKED\ncat /proc/net/route\n"
    )
    result = sandbox.detonate(str(probe), "script", seconds=5)
    assert "CONNECTED" not in result.output
    # Only the loopback interface exists, so there is no default route.
    assert "00000000" not in result.output.split("Iface", 1)[-1]


def test_private_sample_is_still_detonated(sandbox_image, samples, tmp_path):
    """ShadowPot stores captures 0600; the sandbox runs as another user."""
    private = tmp_path / "payload.quarantine"
    private.write_bytes(samples["x86_64"].read_bytes())
    private.chmod(0o600)
    result = sandbox.detonate(str(private), "native", seconds=10)
    assert result.error is None
    assert "198.51.100.23" in result.trace
