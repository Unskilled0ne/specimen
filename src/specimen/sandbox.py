"""Detonate one sample in a throwaway container and collect its syscall trace.

Isolation, from the outside in:
  * --network none: no interfaces but loopback, so C2 and spreading attempts fail
    after the connect() that reveals them;
  * --read-only root with a small noexec-free tmpfs at /tmp: persistence attempts
    are recorded as EROFS failures instead of succeeding;
  * --cap-drop ALL, no-new-privileges, uid 65534: no route to root inside;
  * pids, memory, CPU, open-file and wall-clock limits: fork bombs and miners stop;
  * the sample is bind-mounted read-only and copied in, so the host copy is untouched.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass

DEFAULT_IMAGE = os.environ.get("SPECIMEN_SANDBOX_IMAGE", "specimen-sandbox:local")
# Containers share the host kernel, so a kernel exploit in a sample could escape.
# Set SPECIMEN_RUNTIME=runsc to put gVisor's user-space kernel in between.
RUNTIME = os.environ.get("SPECIMEN_RUNTIME", "")


@dataclass
class Detonation:
    mode: str
    exit_status: int | None
    timed_out: bool
    trace: str
    host_trace: str
    output: str
    error: str | None = None


def choose_mode(static: dict) -> str | None:
    """Pick how to run a sample, or None when it cannot be detonated."""
    if static["file_type"] == "script":
        return "script"
    elf = static.get("elf")
    if static["file_type"] != "elf" or not elf:
        return None
    if elf["arch"] == "x86_64":
        return "native"
    if elf.get("qemu"):
        return elf["qemu"]
    return None


def docker_command(sample: str, mode: str, seconds: int, image: str, name: str) -> list[str]:
    runtime = ["--runtime", RUNTIME] if RUNTIME else []
    return [
        "docker", "run", "--rm", "--name", name, *runtime,
        "--network", "none",
        "--read-only",
        "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=64m",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", "128",
        "--memory", "256m", "--memory-swap", "256m",
        "--cpus", "1",
        "--ulimit", "nofile=256:256",
        "--user", "65534:65534",
        "--hostname", "router",
        "-v", f"{os.path.abspath(sample)}:/in/sample:ro",
        image, mode, str(seconds),
    ]  # fmt: skip


def parse_frames(stdout: str) -> tuple[int | None, str, str, str]:
    """Split the framed stdout written by sandbox/detonate.sh."""
    exit_status = None
    sections = {"TRACE": [], "HOSTTRACE": [], "OUTPUT": [], "ERROR": []}
    current = None
    for line in stdout.splitlines():
        if line.startswith("===SPECIMEN-EXIT==="):
            try:
                exit_status = int(line.split()[-1])
            except ValueError:
                exit_status = None
            continue
        if line.startswith("===SPECIMEN-") and line.endswith("==="):
            current = line[len("===SPECIMEN-") : -3]
            continue
        if current in sections:
            sections[current].append(line)
    if sections["ERROR"]:
        return exit_status, "", "", "SANDBOX ERROR: " + "\n".join(sections["ERROR"]).strip()
    return (
        exit_status,
        "\n".join(sections["TRACE"]).strip(),
        "\n".join(sections["HOSTTRACE"]).strip(),
        "\n".join(sections["OUTPUT"]).strip(),
    )


def detonate(sample: str, mode: str, seconds: int = 30, image: str = DEFAULT_IMAGE) -> Detonation:
    if shutil.which("docker") is None:
        return Detonation(mode, None, False, "", "", "", error="docker is not installed")
    name = f"specimen-{uuid.uuid4().hex[:12]}"
    # Captures are stored 0600; the sandbox user (65534) needs a readable copy. Stage it
    # in a private 0711 directory so only the container can open it by name.
    with tempfile.TemporaryDirectory(prefix="specimen-") as staging:
        os.chmod(staging, 0o711)
        staged = os.path.join(staging, uuid.uuid4().hex)
        shutil.copyfile(sample, staged)
        os.chmod(staged, 0o444)
        command = docker_command(staged, mode, seconds, image, name)
        try:
            proc = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=seconds + 30)
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "kill", name], capture_output=True, check=False)
            return Detonation(mode, None, True, "", "", "", error="container did not stop; killed")
    exit_status, trace, host_trace, output = parse_frames(proc.stdout)
    error = None
    if exit_status is None:
        error = (proc.stderr or "no output from sandbox").strip()[-500:]
    elif output.startswith("SANDBOX ERROR:"):
        error = output
    # `timeout -s KILL` exits 137 when it had to kill the sample.
    return Detonation(mode, exit_status, exit_status == 137, trace, host_trace, output, error)
