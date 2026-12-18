import os
import tempfile
import threading
import time
from pathlib import Path

import pytest

# Keep test runs out of the real audit log. This must be set before the
# application modules are imported, because they read it at import time.
_TMP = Path(tempfile.mkdtemp())
os.environ["AUDIT_LOG_PATH"] = str(_TMP / "audit.log")
os.environ["ARTIFACTS_DIR"] = str(_TMP / "artifacts")
os.environ["APPROVED_CHANGES_DIR"] = str(_TMP / "approved")
# Legacy endpoint tests explicitly opt into local demo mode.
os.environ["SECURE_AI_DEMO_MODE"] = "1"

import api.server as server


@pytest.fixture(scope="session", autouse=True)
def api_server():
    httpd = server.ThreadingHTTPServer(
        ("127.0.0.1", 8081),
        server.APIHandler,
    )

    thread = threading.Thread(
        target=httpd.serve_forever,
        daemon=True,
    )
    thread.start()

    # Wait until the server is actually accepting connections.
    deadline = time.time() + 3

    while time.time() < deadline:
        try:
            import socket

            with socket.create_connection(
                ("127.0.0.1", 8081),
                timeout=0.2,
            ):
                break
        except OSError:
            time.sleep(0.05)
    else:
        httpd.shutdown()
        httpd.server_close()
        raise RuntimeError("API server failed to start")

    yield

    httpd.shutdown()
    thread.join(timeout=3)
    httpd.server_close()


@pytest.fixture(autouse=True)
def enable_demo_mode_for_legacy_api_tests(monkeypatch):
    # Tests that exercise the legacy unauthenticated API explicitly use the
    # isolated demo identity. Individual security tests can override this.
    monkeypatch.setattr(server, "DEMO_MODE", True)
