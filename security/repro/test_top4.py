"""Safe regression/reproduction checks for the Decepticon top-four audit candidates.

The SSRF test only targets a loopback HTTP server created by this test process.
The remaining tests inspect Compose/Dockerfile configuration; they do not attempt
host escape, credential theft, or interaction with external services.
"""
import asyncio
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_vc1_web_get_contents_fetches_loopback_and_follows_redirect(monkeypatch):
    """Exercise the actual decorated tool against a local-only redirect chain."""
    monkeypatch.delenv("EXA_API_KEY", raising=False)

    marker = "DECEPTICON_LOCAL_SSRF_PROOF_7f31"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", "/internal-marker")
                self.end_headers()
                return
            if self.path == "/internal-marker":
                body = marker.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_error(404)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        import sys
        sys.path.insert(0, str(ROOT / "packages" / "decepticon"))
        from decepticon.tools.web.web_research import web_get_contents

        url = f"http://127.0.0.1:{server.server_port}/start"
        result = asyncio.run(
            web_get_contents.ainvoke({"urls_json": json.dumps([url])})
        )
        assert marker in result, result
        assert '"status": 200' in result, result
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_vc1_web_get_contents_fetches_rfc1918_destination(monkeypatch):
    """Fetch a controlled RFC1918 alias on runner loopback, never a real LAN host."""
    monkeypatch.delenv("EXA_API_KEY", raising=False)
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("ALL_PROXY", raising=False)
    monkeypatch.setenv("NO_PROXY", "10.203.0.2")
    monkeypatch.setenv("no_proxy", "10.203.0.2")

    marker = "DECEPTICON_RFC1918_SSRF_PROOF_2c91"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = marker.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    # The workflow adds 10.203.0.2/32 to lo. This is an isolated address
    # owned by this ephemeral runner, not a routable or user LAN target.
    server = ThreadingHTTPServer(("10.203.0.2", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        import sys
        sys.path.insert(0, str(ROOT / "packages" / "decepticon"))
        from decepticon.tools.web.web_research import web_get_contents

        url = f"http://10.203.0.2:{server.server_port}/controlled-private-marker"
        result = asyncio.run(
            web_get_contents.ainvoke({"urls_json": json.dumps([url])})
        )
        assert marker in result, result
        assert '"status": 200' in result, result
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _compose():
    return yaml.safe_load((ROOT / "docker-compose.yml").read_text())


def test_vc3_cli_root_and_writable_docker_socket_configuration():
    compose = _compose()
    cli = compose["services"]["cli"]
    dockerfile = (ROOT / "containers" / "cli.Dockerfile").read_text()
    mounts = cli.get("volumes", [])
    assert any(
        mount.startswith("/var/run/docker.sock:/var/run/docker.sock")
        and not mount.endswith(":ro")
        for mount in mounts
    ), mounts
    assert "USER root" in dockerfile
    # This proves the configuration, not a sandbox escape or a violation of
    # the operator-owned host trust boundary.
    assert "operator" in dockerfile.lower()


def test_vc4_openshell_gateway_is_opt_in_and_has_host_socket_access():
    compose = _compose()
    gateway = compose["services"]["openshell-gateway"]
    assert gateway.get("network_mode") == "host"
    assert "openshell" in gateway.get("profiles", [])
    assert gateway.get("user", "${OPENSHELL_GATEWAY_USER:-0}") == "${OPENSHELL_GATEWAY_USER:-0}"
    assert any("OPENSHELL_COMPUTE_SOCK" in v for v in gateway.get("volumes", []))
    # This proves an opt-in deployment configuration, not a sandbox-to-host
    # exploit path.


def test_vc6_bhce_defaults_are_local_and_service_is_opt_in():
    compose = _compose()
    bhce = compose["services"]["bhce"]
    assert "ad" in bhce.get("profiles", [])
    assert any(
        str(port).startswith("127.0.0.1:")
        for port in bhce.get("ports", [])
    )
    env = bhce.get("environment", {})
    assert env.get("bhe_recreate_default_admin") == "${BHCE_RECREATE_DEFAULT_ADMIN:-false}"
    assert "BHCE_DEFAULT_ADMIN_PASSWORD" in env.get("bhe_default_admin_password", "")
    assert "BHCE_JWT_SIGNING_KEY" in env.get("bhe_crypto_jwt_signing_key", "")


def test_vc1_reads_synthetic_secret_from_private_internal_service(monkeypatch):
    """Prove response-body disclosure from a controlled private service.

    This is a synthetic secret served by this test process on an isolated
    RFC1918 address assigned to the ephemeral GitHub runner. It is not a
    production credential or a request to an actual cloud/internal service.
    """
    monkeypatch.delenv("EXA_API_KEY", raising=False)
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("ALL_PROXY", raising=False)
    monkeypatch.setenv("NO_PROXY", "10.203.0.2")
    monkeypatch.setenv("no_proxy", "10.203.0.2")

    synthetic_secret = "DECEPTICON_SYNTHETIC_INTERNAL_SECRET_8a4d"

    class InternalServiceHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/admin/diagnostics":
                self.send_error(404)
                return
            body = json.dumps({
                "service": "synthetic-internal-admin",
                "credential": synthetic_secret,
                "classification": "TEST_FIXTURE_ONLY",
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("10.203.0.2", 0), InternalServiceHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        import sys
        sys.path.insert(0, str(ROOT / "packages" / "decepticon"))
        from decepticon.tools.web.web_research import web_get_contents

        url = f"http://10.203.0.2:{server.server_port}/admin/diagnostics"
        result = asyncio.run(
            web_get_contents.ainvoke({"urls_json": json.dumps([url])})
        )
        assert synthetic_secret in result, result
        assert "synthetic-internal-admin" in result, result
        assert "TEST_FIXTURE_ONLY" in result, result
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_vc4_live_gateway_allows_unauthenticated_sandbox_creation_from_bridge_peer():
    """Exercise the real OpenShell gateway with no user credentials.

    Starts only the opt-in gateway services against the ephemeral GitHub
    runner's Docker daemon, creates a disposable workspace over plaintext
    gRPC with no bearer token or client certificate, then deletes it.
    No host paths are mounted into a sandbox and no external target is used.
    """
    import subprocess
    import tempfile
    import time
    import urllib.error
    import urllib.request
    import uuid

    from openshell import SandboxClient

    project = "decepticon-vc4-live-proof"
    data_dir = tempfile.mkdtemp(prefix="decepticon-openshell-")
    gateway_config = Path(data_dir) / "gateway.toml"
    config_text = (ROOT / "containers/openshell/gateway.docker.toml").read_text()
    config_text = config_text.replace("/var/lib/openshell", data_dir)
    # The repository's default workload image is its Decepticon-specific GHCR
    # image. This isolated CI reproduction must not depend on GHCR package
    # visibility or a pre-authenticated runner, so use a public minimal image.
    config_text = config_text.replace(
        'default_image         = "ghcr.io/bittersecurity/decepticon-sandbox:latest"',
        'default_image         = "alpine:3.20"',
    )
    gateway_config.write_text(config_text)
    env = os.environ.copy()
    env.update({
        "OPENSHELL_DATA_DIR": data_dir,
        "OPENSHELL_GATEWAY_TOML": str(gateway_config),
        "OPENSHELL_COMPUTE_SOCK": "/var/run/docker.sock",
        "OPENSHELL_GATEWAY_USER": "0",
        "OPENSHELL_GATEWAY_USERNS": "host",
    })
    compose = ["docker", "compose", "-p", project, "--profile", "openshell"]
    subprocess.run(
        compose + ["up", "-d", "openshell-gateway"],
        cwd=ROOT, env=env, check=True, timeout=300,
    )
    try:
        ready = False
        last_error = None
        for _ in range(90):
            try:
                with urllib.request.urlopen(
                    "http://127.0.0.1:8081/readyz", timeout=2
                ) as response:
                    body = response.read().decode()
                    if response.status == 200 and "healthy" in body.lower():
                        ready = True
                        break
            except (OSError, urllib.error.URLError) as exc:
                last_error = exc
            time.sleep(2)
        if not ready:
            diagnostics = subprocess.run(
                compose + ["logs", "--no-color", "openshell-gateway"],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=30,
            ).stdout
            state = subprocess.run(
                compose + ["ps", "-a", "openshell-gateway"],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=30,
            ).stdout
            raise AssertionError(
                f"OpenShell gateway did not become ready: {last_error}\\n"
                f"container state:\\n{state}\\ngateway logs:\\n{diagnostics}"
            )

        # Run the unauthenticated client in a separate Docker bridge network
        # namespace. It has no Docker socket or host mounts; its only route to
        # the host is the gateway TCP listener.
        import base64
        client_program = r'''
import uuid
from openshell import SandboxClient
workspace = 'default'
sandbox_name = 'vc4-proof-' + uuid.uuid4().hex[:8]
with SandboxClient('host.docker.internal:8080', timeout=30) as client:
    health = client.health()
    print('GATEWAY_VERSION=' + str(health.version))
    sandbox = client.create(workspace=workspace, name=sandbox_name)
    print('UNAUTHENTICATED_SANDBOX_CREATED=' + sandbox.name)
    try:
        try:
            client.wait_ready(sandbox.name, workspace=workspace, timeout_seconds=180)
        except Exception:
            # The SDK's wait_ready error omits the gateway's condition details.
            # Fetch the final object while it still exists so CI records the
            # actual provisioning failure reason and message.
            current = client.get(sandbox.name, workspace=workspace)
            print('SANDBOX_FAILURE_STATUS=' + repr(current.status), flush=True)
            print('SANDBOX_FAILURE_CONDITIONS=' + repr(current.conditions), flush=True)
            raise
        result = client.exec(sandbox.name, ['sh', '-lc', 'printf VC4_SANDBOX_EXEC_PROOF'], workspace=workspace)
        assert 'VC4_SANDBOX_EXEC_PROOF' in result.stdout, result
        print('UNAUTHENTICATED_SANDBOX_EXEC=' + result.stdout.strip())
    finally:
        deletion = client.delete(sandbox.name, workspace=workspace)
        client.wait_deleted(sandbox.name, workspace=workspace, expected_sandbox_id=deletion.sandbox_id)
'''
        client_program_b64 = base64.b64encode(client_program.encode()).decode()
        peer_command = (
            'pip install --disable-pip-version-check --quiet openshell==0.1.11 && '
            + 'python -c "import base64; exec(base64.b64decode(\''
            + client_program_b64 + '\'))"'
        )
        peer = subprocess.run(
            [
                'docker', 'run', '--rm', '--network', 'bridge',
                '--add-host=host.docker.internal:host-gateway',
                'python:3.13-slim', 'sh', '-lc', peer_command,
            ],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=600,
        )
        if peer.returncode != 0:
            gateway_logs = subprocess.run(
                compose + ["logs", "--no-color", "openshell-gateway"],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=30,
            ).stdout
            runtime_containers = subprocess.run(
                ["docker", "ps", "-a", "--no-trunc"],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=30,
            ).stdout
            raise AssertionError(
                f'Unauthenticated bridge peer failed: {peer.stdout}\\n{peer.stderr}'
                f'\\nGATEWAY_LOGS:\\n{gateway_logs}'
                f'\\nDOCKER_CONTAINERS:\\n{runtime_containers}'
            )
        assert 'UNAUTHENTICATED_SANDBOX_CREATED=' in peer.stdout, peer.stdout
        assert 'UNAUTHENTICATED_SANDBOX_EXEC=VC4_SANDBOX_EXEC_PROOF' in peer.stdout, peer.stdout
        # Surface the independently executed peer's proof markers in the
        # Actions log instead of keeping them only in subprocess capture.
        print(peer.stdout, flush=True)
    finally:
        subprocess.run(
            compose + ["down", "--remove-orphans", "-v"],
            cwd=ROOT, env=env, check=False, timeout=180,
        )

def test_vc6_live_bhce_default_admin_credentials_on_fresh_install():
    """Verify the Compose-supplied admin credential against a fresh BHCE install.

    Uses the pinned BHCE image, disposable project-scoped volumes/databases,
    a valid throwaway JWT signing key, and a loopback-only published port.
    It only performs the documented login request; it does not access or
    modify graph data. All containers and volumes are removed afterwards.
    """
    import base64
    import json
    import subprocess
    import time
    import urllib.error
    import urllib.request

    project = "decepticon-vc6-default-admin-proof"
    port = "18081"
    username = "admin"
    password = "DecepticonBhceLocal2026!"
    # BloodHound expects the JWT signing key as standard Base64. Supply a
    # deterministic disposable 256-bit value so the test isolates the
    # configured admin credential rather than the repository's invalid
    # local-only placeholder.
    signing_key = base64.b64encode(bytes(range(32))).decode()
    env = os.environ.copy()
    env.update({
        "DECEPTICON_STACK_NAME": "vc6-proof",
        "BHCE_PORT": port,
        "BHCE_TAG": "sha-1a7b3df18a836051643ea3dcb777d20abdb469de",
        # Empty values deliberately exercise Compose's ${VAR:-fallback}
        # path instead of injecting the expected credentials into the test.
        "BHCE_DEFAULT_ADMIN_USERNAME": "",
        "BHCE_DEFAULT_ADMIN_PASSWORD": "",
        "BHCE_DEFAULT_ADMIN_EMAIL": "admin@decepticon.local",
        "BHCE_RECREATE_DEFAULT_ADMIN": "false",
        "BHCE_JWT_SIGNING_KEY": signing_key,
        "POSTGRES_PASSWORD": "vc6-disposable-postgres",
        "BHCE_POSTGRES_PASSWORD": "vc6-disposable-bhce-postgres",
        "BHCE_NEO4J_PASSWORD": "vc6-disposable-neo4j",
    })
    compose = ["docker", "compose", "-p", project, "--profile", "ad"]
    services = ["postgres", "bhce-postgres-init", "bhce-neo4j", "bhce"]
    try:
        subprocess.run(
            compose + ["up", "-d", "--wait", "--wait-timeout", "900"] + services,
            cwd=ROOT, env=env, check=True, timeout=1000,
        )

        base_url = f"http://127.0.0.1:{port}"
        ready = False
        last_error = None
        for _ in range(180):
            try:
                request = urllib.request.Request(
                    base_url + "/api/v2/spec",
                    headers={"Accept": "application/json"},
                )
                with urllib.request.urlopen(request, timeout=3) as response:
                    if response.status == 200:
                        ready = True
                        break
            except (OSError, urllib.error.URLError) as exc:
                last_error = exc
            time.sleep(3)
        if not ready:
            logs = subprocess.run(
                compose + ["logs", "--no-color", "bhce"],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=30,
            ).stdout
            raise AssertionError(
                f"BHCE API did not become ready: {last_error}\n{logs[-12000:]}"
            )

        body = json.dumps({
            "login_method": "secret",
            "username": username,
            "secret": password,
        }).encode()
        request = urllib.request.Request(
            base_url + "/api/v2/login",
            data=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                status = response.status
                payload = json.loads(response.read().decode())
        except urllib.error.HTTPError as exc:
            status = exc.code
            payload = exc.read().decode(errors="replace")
        assert status == 200, (
            f"Compose-default admin login did not authenticate: "
            f"HTTP {status}; response={payload!r}"
        )
        data = payload.get("data", {})
        assert data.get("session_token"), (
            f"Login returned HTTP 200 but no session token: {payload!r}"
        )
        assert data.get("user_id"), f"Login response missing user_id: {payload!r}"
        token = data["session_token"]
        def api_get(path):
            req = urllib.request.Request(
                base_url + path,
                headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=15) as response:
                raw = response.read().decode()
                return response.status, json.loads(raw) if raw else {}

        self_status, self_payload = api_get("/api/v2/self")
        assert self_status == 200, f"/self returned HTTP {self_status}"
        self_data = self_payload.get("data", self_payload)
        print(
            "VC6_SELF_ENDPOINT=SUCCESS "
            f"keys={sorted(self_data.keys())} "
            f"roles={self_data.get('roles', self_data.get('Roles', 'not-present'))}",
            flush=True,
        )
        try:
            users_status, users_payload = api_get("/api/v2/bloodhound-users")
        except urllib.error.HTTPError as exc:
            users_status = exc.code
            users_payload = exc.read().decode(errors="replace")
        print(
            f"VC6_USER_ADMIN_ENDPOINT_HTTP={users_status} "
            f"body_preview={str(users_payload)[:500]}",
            flush=True,
        )

        # A separate peer container on the Compose network checks service-DNS
        # reachability, independent of the host's loopback-only published port.
        network_name = project + "_decepticon-net"
        peer = subprocess.run(
            [
                "docker", "run", "--rm", "--network", network_name,
                "python:3.13-slim", "python", "-c",
                "import json,urllib.request; "
                "u='http://bhce:8080'; "
                "r=urllib.request.urlopen(u+'/api/v2/spec',timeout=15); "
                "assert r.status==200; "
                "print('VC6_COMPOSE_PEER_REACHABILITY=SUCCESS',flush=True); "
                "b=json.dumps({'login_method':'secret','username':'admin',"
                "'secret':'DecepticonBhceLocal2026!'}).encode(); "
                "q=urllib.request.Request(u+'/api/v2/login',data=b,"
                "headers={'Content-Type':'application/json'},method='POST'); "
                "d=json.load(urllib.request.urlopen(q,timeout=15)); "
                "assert d.get('data',{}).get('session_token'); "
                "print('VC6_COMPOSE_PEER_DEFAULT_LOGIN=SUCCESS',flush=True)",
            ],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=120,
        )
        assert peer.returncode == 0, (
            f"Compose-network peer could not reach BHCE: {peer.stdout}\\n{peer.stderr}"
        )
        assert "VC6_COMPOSE_PEER_DEFAULT_LOGIN=SUCCESS" in peer.stdout, peer.stdout
        print(peer.stdout, flush=True)

        print(
            "VC6_FRESH_INSTALL_DEFAULT_ADMIN_LOGIN=SUCCESS "
            f"username={username} user_id={data['user_id']}",
            flush=True,
        )
    finally:
        subprocess.run(
            compose + ["down", "--remove-orphans", "-v"],
            cwd=ROOT, env=env, check=False, timeout=240,
        )

