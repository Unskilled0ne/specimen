import shutil
import subprocess
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
SANDBOX = Path(__file__).parent.parent / "sandbox"


def _docker_ok() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "info"], capture_output=True, check=False).returncode == 0


DOCKER = _docker_ok()


def pytest_collection_modifyitems(config, items):
    if DOCKER:
        return
    skip = pytest.mark.skip(reason="Docker is not available")
    for item in items:
        if "sandbox" in item.keywords:
            item.add_marker(skip)


def _build(tag: str, context: Path):
    subprocess.run(["docker", "build", "-q", "-t", tag, str(context)], check=True, capture_output=True)


@pytest.fixture(scope="session")
def sandbox_image():
    _build("specimen-sandbox:local", SANDBOX)
    return "specimen-sandbox:local"


@pytest.fixture(scope="session")
def samples(tmp_path_factory) -> dict[str, Path]:
    """Benign samples compiled for three architectures inside a throwaway container."""
    _build("specimen-fixtures:local", FIXTURES)
    out = tmp_path_factory.mktemp("samples")
    for name in ("beacon.c", "Makefile"):
        shutil.copy(FIXTURES / name, out / name)
    uid = subprocess.run(["id", "-u"], capture_output=True, text=True, check=True).stdout.strip()
    gid = subprocess.run(["id", "-g"], capture_output=True, text=True, check=True).stdout.strip()
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-u",
            f"{uid}:{gid}",
            "-v",
            f"{out}:/src",
            "specimen-fixtures:local",
            "make",
            "-s",
        ],
        check=True,
        capture_output=True,
    )
    shutil.copy(FIXTURES / "dropper.sh", out / "dropper.sh")
    return {
        "x86_64": out / "beacon.x86_64",
        "arm": out / "beacon.arm",
        "mips": out / "beacon.mips",
        "dropper": out / "dropper.sh",
    }
