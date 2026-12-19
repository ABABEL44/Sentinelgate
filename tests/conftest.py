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
# A demo-mode approver token is no longer baked into the source (see
# api/server.py's _load_approver_tokens) — tests need one configured so the
# demo-mode approval tests have something to exercise.
os.environ.setdefault("APPROVER_TOKEN_LEAD_ANALYST", "test-only-approver-token")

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
