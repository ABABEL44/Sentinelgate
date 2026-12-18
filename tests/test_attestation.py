import pytest

from tool_router.attestation import DockerSandboxAttestor, SandboxAttestationError

NET = {"Driver": "bridge", "Internal": True, "IPAM": {"Config": [{"Subnet": "10.50.0.0/24"}]},
       "Containers": {"a": {"Name": "toolrunner", "IPv4Address": "10.50.0.20/24"},
                      "b": {"Name": "lab-webapp", "IPv4Address": "10.50.0.12/24"}}}


def fake(monkeypatch, runner_nets, target_nets=("sandbox_sandbox-net",), net=NET):
    def _docker(self, *args):
        if args[0] == "network":
            return [net]
        name = args[1]
        nets = runner_nets if name == "toolrunner" else target_nets
        if name == "toolrunner":
            return [{
                "NetworkSettings": {"Networks": {n: {} for n in nets}},
                "Config": {"User": "10001:10001"},
                "HostConfig": {
                    "ReadonlyRootfs": True,
                    "CapDrop": ["ALL"],
                    "SecurityOpt": ["no-new-privileges:true"],
                    "PidsLimit": 128,
                },
            }]
        return [{"NetworkSettings": {"Networks": {n: {} for n in nets}}}]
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


@pytest.mark.parametrize(
    "field,value,match",
    [
        ("User", "0:0", "non-root"),
        ("ReadonlyRootfs", False, "read-only"),
        ("CapDrop", [], "drop all Linux capabilities"),
        ("SecurityOpt", [], "no-new-privileges"),
        ("PidsLimit", 0, "PID limit"),
        ("PidsLimit", 129, "PID limit"),
    ],
)
def test_runtime_hardening_is_attested(monkeypatch, field, value, match):
    fake(monkeypatch, ["sandbox_sandbox-net"])
    original = DockerSandboxAttestor._inspect_container

    def inspect(self, container):
        result = original(self, container)
        if container == "toolrunner":
            if field == "User":
                result["Config"]["User"] = value
            else:
                result["HostConfig"][field] = value
        return result

    monkeypatch.setattr(DockerSandboxAttestor, "_inspect_container", inspect)
    with pytest.raises(SandboxAttestationError, match=match):
        DockerSandboxAttestor(lan_mode=False).attest()
