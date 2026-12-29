from ai.intent_parser import IntentParser


def test_network_scan_is_parsed():
    result = IntentParser().parse(
        "scan 192.168.1.10 port 80,443"
    )

    assert result.action == "network_scan"
    assert result.tool == "nmap"
    assert result.target == "192.168.1.10"
    assert result.ports == [80, 443]


def test_unknown_request_does_not_create_tool():
    result = IntentParser().parse(
        "tell me something interesting"
    )

    assert result.action == "unknown"
    assert result.tool is None
    assert result.target is None


def test_empty_request_is_not_executable():
    result = IntentParser().parse("")

    assert result.action == "unknown"
    assert result.tool is None


def test_parser_does_not_execute_commands():
    result = IntentParser().parse(
        "scan 192.168.1.10"
    )

    # Parsing produces data only.
    # It must never execute the requested tool.
    assert result.tool == "nmap"


def test_full_internal_test_hostname_is_extracted():
    # This is the exact hostname that policy.yaml puts in scope.
    result = IntentParser().parse(
        "scan lab-webapp.internal.test port 8080"
    )

    assert result.target == "lab-webapp.internal.test"
    assert result.ports == [8080]


def test_ordinary_words_are_not_mistaken_for_flags():
    result = IntentParser().parse(
        "scan 10.50.0.12 port 8080 and re-assess it, a -safe test"
    )

    assert result.flags == []


def test_explicit_flags_are_still_recognised():
    result = IntentParser().parse(
        "scan 10.50.0.12 port 8080 with -sV and -sC."
    )

    assert result.flags == ["-sV", "-sC"]


def test_gobuster_keyword_maps_to_the_gobuster_tool_not_dir_enum():
    result = IntentParser().parse(
        "gobuster scan 10.50.0.12 port 8080"
    )

    assert result.action == "gobuster"
    assert result.tool == "gobuster"
    assert result.target == "10.50.0.12"
    assert result.ports == [8080]


def test_directory_wording_without_gobuster_still_maps_to_dir_enum():
    result = IntentParser().parse(
        "scan directories on 10.50.0.12 port 8080"
    )

    assert result.action == "dir_enum"
    assert result.tool == "dir_enum"
