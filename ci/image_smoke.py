#!/usr/bin/env python3
"""Exercise the finished image without mounting source files or credentials."""
import http.client
import json
import subprocess
import tarfile
import time
from contextlib import ExitStack
from pathlib import PurePosixPath
from uuid import uuid4

IMAGE = "kel284-chat"
BINARY = "chat-server"
PORT = 8083
SERVICE = "chat-service"


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def check_layout(container):
    config = json.loads(docker("image", "inspect", IMAGE))[0]["Config"]
    assert config["User"] == "65532:65532"
    assert config["Entrypoint"] == [f"/usr/local/bin/{BINARY}"]
    assert f"{PORT}/tcp" in config["ExposedPorts"]
    assert not any(key.startswith(("JWT_SECRET=", "DATABASE_URL=", "INTERNAL_SERVICE_CREDENTIAL="))
                   for key in config["Env"])
    files = set()
    with subprocess.Popen(["docker", "export", container], stdout=subprocess.PIPE) as export:
        with tarfile.open(fileobj=export.stdout, mode="r|") as archive:
            for entry in archive:
                if entry.isfile():
                    files.add(PurePosixPath(entry.name))
        export.stdout.read()
        assert export.wait() == 0
    assert PurePosixPath("usr/local/bin", BINARY) in files
    assert PurePosixPath("etc/ssl/certs/ca-certificates.crt") in files
    for path in files:
        assert not {"fixtures", "tests", "src", ".git", ".cargo", "go"}.intersection(path.parts), path
        assert not path.name.startswith(".env") and path.suffix not in {".key", ".p12", ".pfx"}, path
        assert path.name not in {"go", "gofmt", "cargo", "rustc", "https_check"}, path


def wait_for_health(container, port):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if docker("inspect", "-f", "{{.State.Status}}", container) != "running":
            break
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        try:
            conn.request("GET", "/health")
            response = conn.getresponse()
            assert response.status == 200
            assert json.load(response) == {"service": SERVICE, "status": "healthy"}
            print(f"{BINARY} :{PORT}/health 200 healthy", flush=True)
            return
        except (OSError, http.client.HTTPException):
            time.sleep(0.25)
        finally:
            conn.close()
    raise RuntimeError("server did not become healthy")


def main():
    with ExitStack() as cleanup:
        options = ["--read-only", "-p", f"127.0.0.1::{PORT}"]
        env = {
            "JWT_SECRET": uuid4().hex,
            "APP_URL": "http://localhost:3000",
            "INTERNAL_SERVICE_CREDENTIAL": uuid4().hex,
            "ACADEMIC_SERVICE_URL": "http://localhost:8081",
            "BILLING_SERVICE_URL": "http://localhost:8082",
            "BILLING_WORKERS_ENABLED": "false",
            "SESSION_GENERATION_WORKER_ENABLED": "false",
            "SESSION_REMINDER_WORKER_ENABLED": "false",
            "PARENT_NOTIFICATION_WORKER_ENABLED": "false",
            "PRIVATE_REQUEST_CHAT_WORKER_ENABLED": "false",
        }
        network = docker("network", "create", "kel284-" + uuid4().hex)
        cleanup.callback(docker, "network", "rm", network)
        password = uuid4().hex
        db = docker("run", "-d", "--network", network, "--network-alias", "db",
                    "-e", f"POSTGRES_PASSWORD={password}", "postgres:18-alpine")
        cleanup.callback(docker, "rm", "-f", db)
        for _ in range(60):
            if subprocess.run(["docker", "exec", db, "pg_isready", "-h", "127.0.0.1"],
                              stdout=subprocess.DEVNULL).returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("PostgreSQL did not start")
        options.extend(["--network", network])
        env["DATABASE_URL"] = f"postgres://postgres:{password}@db/postgres?sslmode=disable"
        for key, value in env.items():
            options.extend(["-e", f"{key}={value}"])
        container = docker("create", *options, IMAGE)
        cleanup.callback(docker, "rm", "-f", container)
        check_layout(container)
        docker("start", container)
        try:
            port = int(docker("port", container, str(PORT)).rsplit(":", 1)[1])
            wait_for_health(container, port)
            docker("stop", "--time", "20", container)
            assert docker("wait", container) == "0"
            print("SIGTERM exit 0", flush=True)
        except Exception:
            subprocess.run(["docker", "logs", container], check=False)
            raise


if __name__ == "__main__":
    main()
