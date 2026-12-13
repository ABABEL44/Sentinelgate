import json

from audit.audit_log import AuditLogger


def test_audit_chain_valid(tmp_path):
    log = tmp_path / "audit.log"
    logger = AuditLogger(log)

    logger.append({
        "event": "policy_decision",
        "decision": "allow",
        "tool": "nmap",
    })

    logger.append({
        "event": "tool_execution",
        "decision": "executed",
        "tool": "nmap",
    })

    valid, message = logger.verify()

    assert valid is True
    assert "valid" in message.lower()


def test_audit_chain_detects_tampering(tmp_path):
    log = tmp_path / "audit.log"
    logger = AuditLogger(log)

    logger.append({
        "event": "policy_decision",
        "decision": "allow",
        "tool": "nmap",
    })

    logger.append({
        "event": "tool_execution",
        "decision": "executed",
        "tool": "nmap",
    })

    lines = log.read_text().splitlines()

    record = json.loads(lines[0])
    record["decision"] = "deny"

    lines[0] = json.dumps(record)
    log.write_text("\n".join(lines) + "\n")

    valid, message = logger.verify()

    assert valid is False
    assert "tampering" in message.lower()


def test_concurrent_appends_keep_the_chain_valid(tmp_path):
    """The API serves requests on several threads at once."""
    import threading

    logger = AuditLogger(tmp_path / "audit.log")

    def worker():
        for i in range(15):
            logger.append({"event": "policy_decision", "i": i})

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    valid, message = logger.verify()

    assert valid is True, message
    assert len((tmp_path / "audit.log").read_text().splitlines()) == 8 * 15
