import pytest

from tool_router.attestation import DockerSandboxAttestor, SandboxAttestationError

NET = {"Driver": "bridge", "Internal": True, "IPAM": {"Config": [{"Subnet": "10.50.0.0/24"}]},
       "Containers": {"a": {"Name": "toolrunner", "IPv4Address": "10.50.0.20/24"},
                      "b": {"Name": "lab-webapp", "IPv4Address": "10.50.0.12/24"}}}

# Matches what `docker inspect` actually reports for a container started
# from docker-compose.sandbox.yml's settings — note the "CAP_" prefix Docker
# adds to CapAdd (but not to the special "ALL" in CapDrop); a CI run against
# the real sandbox caught this once already when the mock here used the bare
# compose-file spelling ("NET_RAW") instead. Tests that only care about
# networking use this unmodified.
HARDENED_RUNNER = {
    "Config": {"User": "toolrunner"},
    "HostConfig": {"ReadonlyRootfs": True, "CapDrop": ["ALL"], "CapAdd": ["CAP_NET_RAW", "CAP_NET_ADMIN"],
                   "SecurityOpt": ["no-new-privileges:true"], "PidsLimit": 200},
}


def fake(monkeypatch, runner_nets, target_nets=("sandbox_sandbox-net",), net=NET, runner_extra=None):
    runner_extra = HARDENED_RUNNER if runner_extra is None else runner_extra

    def _docker(self, *args):
        if args[0] == "network":
            return [net]
        name = args[1]
        if name == "toolrunner":
            return [{**runner_extra, "NetworkSettings": {"Networks": {n: {} for n in runner_nets}}}]
        return [{"NetworkSettings": {"Networks": {n: {} for n in target_nets}}}]
    monkeypatch.setattr(DockerSandboxAttestor, "_docker", _docker)


def test_default_isolated_setup_passes(monkeypatch):
    fake(monkeypatch, ["sandbox_sandbox-net"])
    assert DockerSandboxAttestor(lan_mode=False).attest()


def test_extra_network_is_refused_without_lan_mode(monkeypatch):
    fake(monkeypatch, ["sandbox_sandbox-net", "sandbox_lan-out"])
    with pytest.raises(SandboxAttestationError, match="SANDBOX_LAN_MODE"):
        DockerSandboxAttestor(lan_mode=False).attest()


def test_lan_mode_requires_the_lan_network_and_nothing_else(monkeypatch):
    fake(monkeypatch, ["sandbox_sandbox-net", "sandbox_lan-out"])
    assert DockerSandboxAttestor(lan_mode=True).attest()
    fake(monkeypatch, ["sandbox_sandbox-net", "bridge"])
    with pytest.raises(SandboxAttestationError):
        DockerSandboxAttestor(lan_mode=True).attest()
    fake(monkeypatch, ["sandbox_sandbox-net"])  # LAN mode on but not actually set up
    with pytest.raises(SandboxAttestationError):
        DockerSandboxAttestor(lan_mode=True).attest()


def test_target_must_stay_isolated(monkeypatch):
    fake(monkeypatch, ["sandbox_sandbox-net"], target_nets=["sandbox_sandbox-net", "bridge"])
    with pytest.raises(SandboxAttestationError, match="Target"):
        DockerSandboxAttestor(lan_mode=False).attest()


def test_non_internal_network_still_refused(monkeypatch):
    fake(monkeypatch, ["sandbox_sandbox-net"], net={**NET, "Internal": False})
    with pytest.raises(SandboxAttestationError, match="not internal"):
        DockerSandboxAttestor(lan_mode=False).attest()


# ---------------------------------------------------------------------------
# Runtime hardening: non-root, read-only rootfs, dropped capabilities,
# no-new-privileges, bounded PID limit. The isolated network alone isn't
# enough if the tool runner itself was weakened back to a privileged
# container, so attestation checks this too and fails closed.
# ---------------------------------------------------------------------------

def _runner(**overrides):
    config = dict(HARDENED_RUNNER["Config"])
    host = dict(HARDENED_RUNNER["HostConfig"])
    for key, value in overrides.items():
        if key == "User":
            config["User"] = value
        else:
            host[key] = value
    return {"Config": config, "HostConfig": host}


def test_hardened_runner_passes(monkeypatch):
    fake(monkeypatch, ["sandbox_sandbox-net"])
    assert DockerSandboxAttestor(lan_mode=False).attest()


@pytest.mark.parametrize(
    "overrides,match",
    [
        ({"User": "root"}, "not run as root"),
        ({"User": "0"}, "not run as root"),
        ({"User": ""}, "not run as root"),
        ({"ReadonlyRootfs": False}, "read-only"),
        ({"CapDrop": []}, "drop all"),
        ({"CapAdd": ["NET_RAW", "NET_ADMIN", "SYS_ADMIN"]}, "unexpected added capabilities"),
        ({"SecurityOpt": []}, "no-new-privileges"),
        ({"PidsLimit": 0}, "PID limit"),
        ({"PidsLimit": 1000}, "PID limit"),
        ({"PidsLimit": None}, "PID limit"),
    ],
)
def test_weakened_runner_hardening_is_refused(monkeypatch, overrides, match):
    fake(monkeypatch, ["sandbox_sandbox-net"], runner_extra=_runner(**overrides))
    with pytest.raises(SandboxAttestationError, match=match):
        DockerSandboxAttestor(lan_mode=False).attest()
