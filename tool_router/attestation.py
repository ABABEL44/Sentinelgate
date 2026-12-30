from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass


class SandboxAttestationError(RuntimeError):
    pass


@dataclass(frozen=True)
class SandboxAttestation:
    toolrunner: str = "toolrunner"
    target: str = "lab-webapp"
    network: str = "sandbox_sandbox-net"
    toolrunner_ip: str = "10.50.0.20"
    target_ip: str = "10.50.0.12"
    subnet: str = "10.50.0.0/24"
    lan_network: str = "sandbox_lan-out"


class DockerSandboxAttestor:
    """
    Verifies the Docker runtime immediately before tool execution.

    This is intentionally fail-closed. If Docker cannot be inspected,
    execution is refused.
    """

    def __init__(self, expected: SandboxAttestation | None = None, lan_mode: bool | None = None):
        self.expected = expected or SandboxAttestation()
        # LAN mode is an explicit opt-in (SANDBOX_LAN_MODE=1) that lets the
        # tool runner reach your local network. Without it, ANY extra network
        # on the tool runner makes attestation fail.
        self.lan_mode = os.environ.get("SANDBOX_LAN_MODE") == "1" if lan_mode is None else lan_mode

    def _inspect_container(self, container: str) -> dict:
        data = self._docker("inspect", container)
        if not isinstance(data, list) or not data or not isinstance(data[0], dict):
            raise SandboxAttestationError(f"Could not inspect container {container}")
        return data[0]

    def _attached_networks(self, container: str) -> set[str]:
        data = self._inspect_container(container)
        nets = (data.get("NetworkSettings") or {}).get("Networks") or {}
        return set(nets)

    def _docker(self, *args: str) -> object:
        try:
            result = subprocess.run(
                ["docker", *args],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SandboxAttestationError(
                f"Unable to inspect Docker sandbox: {exc}"
            ) from exc

        if result.returncode != 0:
            raise SandboxAttestationError(
                "Docker inspection failed: "
                f"{result.stderr.strip()}"
            )

        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise SandboxAttestationError(
                "Docker returned invalid JSON"
            ) from exc

    def attest(self) -> SandboxAttestation:
        network_data = self._docker(
            "network",
            "inspect",
            self.expected.network,
        )

        if not isinstance(network_data, list) or not network_data:
            raise SandboxAttestationError(
                "Expected sandbox network was not found"
            )

        network = network_data[0]

        if network.get("Driver") != "bridge":
            raise SandboxAttestationError(
                "Sandbox network is not a Docker bridge"
            )

        if network.get("Internal") is not True:
            raise SandboxAttestationError(
                "Sandbox network is not internal"
            )

        configs = network.get("IPAM", {}).get("Config", [])

        if not any(
            config.get("Subnet") == self.expected.subnet
            for config in configs
        ):
            raise SandboxAttestationError(
                f"Expected subnet {self.expected.subnet} not present"
            )

        containers = network.get("Containers", {})

        found = {
            container.get("Name"): container.get("IPv4Address")
            for container in containers.values()
        }

        expected = {
            self.expected.toolrunner: f"{self.expected.toolrunner_ip}/24",
            self.expected.target: f"{self.expected.target_ip}/24",
        }

        for name, ip in expected.items():
            if found.get(name) != ip:
                raise SandboxAttestationError(
                    f"Sandbox container attestation failed for "
                    f"{name}: expected {ip}, got {found.get(name)!r}"
                )

        allowed_runner = {self.expected.network} | ({self.expected.lan_network} if self.lan_mode else set())
        runner_nets = self._attached_networks(self.expected.toolrunner)
        if runner_nets != allowed_runner:
            raise SandboxAttestationError(
                f"Tool runner networks are {sorted(runner_nets)}, expected {sorted(allowed_runner)}"
                + ("" if self.lan_mode else " (set SANDBOX_LAN_MODE=1 only if you intend to scan your LAN)"))
        target_nets = self._attached_networks(self.expected.target)
        if target_nets != {self.expected.network}:
            raise SandboxAttestationError(f"Target must only be on the sandbox network, found {sorted(target_nets)}")

        self._attest_runtime_hardening()
        return self.expected

    # -- container runtime hardening (docker-compose.sandbox.yml's job; this
    # just refuses to proceed if that configuration was ever weakened) ------

    _ALLOWED_CAPS = {"NET_RAW", "NET_ADMIN"}  # the only ones nmap -sS needs
    _MAX_PIDS_LIMIT = 256

    @staticmethod
    def _normalize_caps(names) -> set[str]:
        # `docker-compose.yml` writes bare names ("NET_RAW"), but `docker
        # inspect` reports them back with a "CAP_" prefix ("CAP_NET_RAW") —
        # strip it so both sides compare the same way.
        return {name.removeprefix("CAP_").upper() for name in names}

    def _attest_runtime_hardening(self) -> None:
        runner = self._inspect_container(self.expected.toolrunner)
        config = runner.get("Config") or {}
        host = runner.get("HostConfig") or {}

        user = config.get("User")
        if not user or user in ("root", "0", "0:0"):
            raise SandboxAttestationError(
                f"Tool runner must not run as root, found User={user!r}")

        if host.get("ReadonlyRootfs") is not True:
            raise SandboxAttestationError("Tool runner root filesystem must be read-only")

        cap_drop = self._normalize_caps(host.get("CapDrop") or [])
        if "ALL" not in cap_drop:
            raise SandboxAttestationError("Tool runner must drop all Linux capabilities")

        cap_add = self._normalize_caps(host.get("CapAdd") or [])
        if not cap_add <= self._ALLOWED_CAPS:
            raise SandboxAttestationError(
                f"Tool runner has unexpected added capabilities: {sorted(cap_add - self._ALLOWED_CAPS)}")

        security_opt = host.get("SecurityOpt") or []
        if not any("no-new-privileges" in item for item in security_opt):
            raise SandboxAttestationError("Tool runner must enable no-new-privileges")

        pids_limit = host.get("PidsLimit")
        if not isinstance(pids_limit, int) or not 0 < pids_limit <= self._MAX_PIDS_LIMIT:
            raise SandboxAttestationError(
                f"Tool runner must enforce a PID limit between 1 and {self._MAX_PIDS_LIMIT}, found {pids_limit!r}")
