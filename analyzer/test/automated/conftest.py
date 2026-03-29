"""
Shared fixtures for tcpwatch integration tests.

Test flow:
  1. Build tcpwatch binary (session-scoped)
  2. Start docker-compose (attacker + target containers) (session-scoped)
  3. Find the bridge network interface on the host
  4. Per-test: start tcpwatch on bridge interface, run attack, wait, stop tcpwatch
  5. Parse logs and assert expected alerts are present
"""

import os
import re
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

# --------------------------------------------------------------------------- #
# Paths                                                                        #
# --------------------------------------------------------------------------- #

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
TEST_DIR = Path(__file__).resolve().parent
DOCKER_DIR = PROJECT_ROOT / "test" / "docker"
BINARY = PROJECT_ROOT / "tcpwatch"
LOG_DIR = PROJECT_ROOT / "logs"

ATTACKER_IP = "172.28.0.10"
TARGET_IP = "172.28.0.20"
COMPOSE_FILE = DOCKER_DIR / "docker-compose.yml"


# --------------------------------------------------------------------------- #
# Data classes                                                                 #
# --------------------------------------------------------------------------- #

@dataclass
class AlertEntry:
    """Parsed alert from tcpwatch log file."""
    timestamp: str
    level: str
    module: str
    description: str
    src_ip: str
    dst_ip: str
    dst_port: int

    # Pattern:  [ALERT] [LEVEL] [module] description  src=x.x.x.x  dst=y.y.y.y:port
    _PATTERN = re.compile(
        r"\[(?P<ts>[^\]]+)\]\s+"
        r"\[ALERT\]\s+"
        r"\[(?P<level>[^\]]+)\]\s+"
        r"\[(?P<module>[^\]]+)\]\s+"
        r"(?P<desc>.+?)\s+"
        r"src=(?P<src>[^\s]+)\s+"
        r"dst=(?P<dst>[^:]+):(?P<port>\d+)"
    )

    @classmethod
    def parse_line(cls, line: str):
        m = cls._PATTERN.search(line)
        if not m:
            return None
        return cls(
            timestamp=m.group("ts"),
            level=m.group("level"),
            module=m.group("module"),
            description=m.group("desc"),
            src_ip=m.group("src"),
            dst_ip=m.group("dst"),
            dst_port=int(m.group("port")),
        )


def parse_log(log_path: Path) -> list[AlertEntry]:
    """Parse all alerts from a tcpwatch log file."""
    alerts = []
    if not log_path.exists():
        return alerts
    for line in log_path.read_text().splitlines():
        entry = AlertEntry.parse_line(line)
        if entry:
            alerts.append(entry)
    return alerts


def alerts_contain(alerts: list[AlertEntry], module: str,
                   src_ip: str = None, dst_ip: str = None) -> bool:
    """Check if any alert matches the given module (and optionally src/dst)."""
    for a in alerts:
        if a.module != module:
            continue
        if src_ip and a.src_ip != src_ip:
            continue
        if dst_ip and a.dst_ip != dst_ip:
            continue
        return True
    return False


# --------------------------------------------------------------------------- #
# Fixtures — session-scoped (build + docker)                                   #
# --------------------------------------------------------------------------- #

@pytest.fixture(scope="session", autouse=True)
def build_tcpwatch():
    """Build the tcpwatch binary before any tests run."""
    result = subprocess.run(
        ["make", "clean"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
    )
    result = subprocess.run(
        ["make"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.fail(f"make failed:\n{result.stderr}")
    assert BINARY.exists(), f"Binary not found at {BINARY}"


@pytest.fixture(scope="session", autouse=True)
def docker_env(build_tcpwatch):
    """Start docker-compose environment and tear it down after all tests."""
    # Build and start containers
    subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "build"],
        cwd=DOCKER_DIR,
        capture_output=True,
        text=True,
        check=True,
    )
    subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "up", "-d"],
        cwd=DOCKER_DIR,
        capture_output=True,
        text=True,
        check=True,
    )

    # Wait for containers to be running
    for _ in range(10):
        result = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", "tcpwatch_attacker"],
            capture_output=True, text=True,
        )
        if result.stdout.strip() == "true":
            break
        time.sleep(1)
    else:
        pytest.fail("Attacker container did not start in time")

    yield

    # Teardown
    subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "down", "-v"],
        cwd=DOCKER_DIR,
        capture_output=True,
        text=True,
    )


@pytest.fixture(scope="session")
def bridge_interface(docker_env):
    """Find the host-side bridge interface for the tcpwatch_net network."""
    result = subprocess.run(
        ["docker", "network", "inspect", "docker_tcpwatch_net",
         "-f", "{{.Id}}"],
        capture_output=True, text=True,
    )
    network_id = result.stdout.strip()[:12]
    if not network_id:
        pytest.fail("Could not find tcpwatch_net network ID")

    # Docker bridge interfaces are named br-<first12chars of network id>
    iface = f"br-{network_id}"

    # Verify the interface exists
    result = subprocess.run(
        ["ip", "link", "show", iface],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        pytest.fail(f"Bridge interface {iface} not found on host")

    return iface


# --------------------------------------------------------------------------- #
# Fixtures — per-test (tcpwatch process)                                       #
# --------------------------------------------------------------------------- #

@pytest.fixture()
def tcpwatch(bridge_interface, tmp_path):
    """
    Start tcpwatch on the bridge interface, yield control to the test,
    then stop it and return parsed alerts.

    Usage in tests:
        def test_something(tcpwatch):
            proc, get_alerts = tcpwatch
            # ... run attack ...
            time.sleep(3)
            alerts = get_alerts()
            assert alerts_contain(alerts, "syn_flood")
    """
    log_file = LOG_DIR / f"{bridge_interface}.log"

    # Remove old log so we only see alerts from this test
    if log_file.exists():
        log_file.unlink()

    # Start tcpwatch as root (needs CAP_NET_RAW)
    proc = subprocess.Popen(
        ["sudo", str(BINARY), "-i", bridge_interface, "-v"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    # Give tcpwatch time to initialize the raw socket
    time.sleep(1)

    def get_alerts() -> list[AlertEntry]:
        """Stop tcpwatch and return parsed alerts."""
        # Send SIGINT for clean shutdown (writes profiles)
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        return parse_log(log_file)

    yield proc, get_alerts

    # Safety net: ensure process is dead even if test didn't call get_alerts
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def run_attack(script: str, *args, timeout: int = 30):
    """Execute an attack script inside the attacker container."""
    cmd = ["docker", "exec", "tcpwatch_attacker", f"/attacks/{script}"] + list(args)
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return result
