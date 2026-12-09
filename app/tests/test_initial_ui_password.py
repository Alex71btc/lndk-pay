import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import app as backend, config, ui_password

APP = Path(__file__).resolve().parents[1]
INITIAL_PASSWORD = "test-initial-password"


class InitialUiPasswordTests(unittest.TestCase):
    def setUp(self):
        temp_dir = TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        tmp_path = Path(temp_dir.name)
        config_path = tmp_path / "config.json"
        ready = tmp_path / "server-started"
        uvicorn = tmp_path / "uvicorn"
        uvicorn.write_text(
            '#!/bin/sh\n'
            'test "${BOLT12_PAY_INITIAL_PASSWORD+x}" != x || exit 78\n'
            'case " $* " in *" --no-proxy-headers "*) ;; *) exit 79 ;; esac\n'
            'touch "$APP_DATA_DIR/server-started"\n'
        )
        uvicorn.chmod(0o700)
        env = {
            **os.environ,
            "APP_DATA_DIR": str(tmp_path),
            "APP_CONFIG_PATH": str(config_path),
            "PATH": os.pathsep.join([str(tmp_path), str(Path(sys.executable).parent), os.environ["PATH"]]),
        }
        env.pop("BOLT12_PAY_INITIAL_PASSWORD", None)
        env.pop("PAY_UI_PASSWORD", None)

        def run(**variables):
            ready.unlink(missing_ok=True)
            return subprocess.run(
                ["sh", str(APP / "entrypoint.sh")], cwd=APP, env=env | variables,
                text=True, capture_output=True, timeout=10,
            )

        self.config_path = config_path
        self.ready = ready
        self.run_entrypoint = run

    def test_initial_password_protects_first_setup_request_and_unlocks_nwc(self):
        config_path, ready = self.config_path, self.ready
        result = self.run_entrypoint(BOLT12_PAY_INITIAL_PASSWORD=INITIAL_PASSWORD)
        assert result.returncode == 0, result.stderr
        assert ready.exists()
        assert INITIAL_PASSWORD not in result.stdout + result.stderr
        assert INITIAL_PASSWORD not in config_path.read_text()
        encoded = json.loads(config_path.read_text())["ui_password_hash"]
        assert ui_password.is_argon_hash(encoded)
        assert ui_password.verify_ui_password(INITIAL_PASSWORD, encoded)

        self.enterContext(patch.object(config, "CONFIG_PATH", str(config_path)))
        self.enterContext(patch.multiple(backend, PAY_UI_PASSWORD="", PAY_SESSIONS={}, NWC_SESSIONS={}))
        client = TestClient(backend.app, base_url="https://testserver")
        self.addCleanup(client.close)

        assert client.get("/api/setup/config").status_code == 401
        assert client.post("/api/setup/config", json={"password": "different-password"}).status_code == 401
        assert client.post("/api/auth/login", json={"password": INITIAL_PASSWORD}).status_code == 200
        assert client.get("/api/setup/config").status_code == 200
        csrf = {"X-CSRF-Token": client.cookies["csrf_token"]}
        assert client.post("/api/admin/nwc/unlock", json={"password": INITIAL_PASSWORD}).status_code == 403
        assert client.post("/api/admin/nwc/unlock", json={"password": INITIAL_PASSWORD}, headers=csrf).status_code == 200


    def test_initial_password_does_not_complete_backend_setup(self):
        result = self.run_entrypoint(
            BOLT12_PAY_INITIAL_PASSWORD=INITIAL_PASSWORD
        )
        assert result.returncode == 0, result.stderr

        self.enterContext(
            patch.object(config, "CONFIG_PATH", str(self.config_path))
        )
        self.enterContext(
            patch.multiple(
                backend,
                PAY_UI_PASSWORD="",
                PAY_SESSIONS={},
                NWC_SESSIONS={},
            )
        )

        client = TestClient(
            backend.app, base_url="https://testserver"
        )
        self.addCleanup(client.close)

        assert client.post(
            "/api/auth/login",
            json={"password": INITIAL_PASSWORD},
        ).status_code == 200

        assert client.get(
            "/api/auth/session"
        ).json()["setup_required"] is True

        for url in ("/pay", "/pay-login"):
            response = client.get(url, follow_redirects=False)
            assert response.status_code == 307
            assert response.headers["location"] == "/app?setup=1"

        # Persist a simulated, successfully configured backend.
        cfg = config.load_config()
        cfg["lightning_backend"]["active"] = "lnd-default"
        cfg["lightning_backend"]["lnd"] = {
            "enabled": True,
            "removed": False,
            "access_requested": True,
            "node_id": "02" + "ab" * 32,
        }
        config.save_config(cfg)

        cfg = config.load_config()
        assert cfg["lightning_backend"][
            "initial_backend_setup_completed"
        ] is True

        assert client.get(
            "/api/auth/session"
        ).json()["setup_required"] is False

        # Deactivation preserves the existing backend.
        cfg["lightning_backend"]["active"] = None
        cfg["lightning_backend"]["lnd"]["enabled"] = False
        config.save_config(cfg)

        assert client.get(
            "/api/auth/session"
        ).json()["setup_required"] is False

        # Removing the last backend requires Setup again.
        cfg = config.load_config()
        cfg["lightning_backend"]["lnd"]["removed"] = True
        cfg["lightning_backend"]["lnd"]["access_requested"] = False
        config.save_config(cfg)

        assert client.get(
            "/api/auth/session"
        ).json()["setup_required"] is True

        for url in ("/pay", "/pay-login"):
            response = client.get(url, follow_redirects=False)
            assert response.status_code == 307
            assert response.headers["location"] == "/app?setup=1"

        # Phoenixd connected or paused: Pay remains available.
        cfg = config.load_config()
        settings = cfg["lightning_backend"]
        settings["phoenixd"] = {"id": "phoenix-test", "paused": False}
        settings["active"] = "phoenix-test"
        config.save_config(cfg)

        assert backend._is_initial_setup_required() is False

        settings["phoenixd"]["paused"] = True
        settings["active"] = None
        config.save_config(cfg)

        assert backend._is_initial_setup_required() is False

        # Removing Phoenixd must return to Setup as well.
        settings["detached_phoenixd"] = [settings.pop("phoenixd")]
        config.save_config(cfg)

        assert backend._is_initial_setup_required() is True
        assert config.load_config()["lightning_backend"][
            "initial_backend_setup_completed"
        ] is True

    def test_restart_preserves_saved_password_and_config(self):
        config_path, ready = self.config_path, self.ready
        before = json.dumps({"ui_password_hash": config.hash_ui_password("owner-password"),
                             "aliases": {"example": {"backend_id": "lnd-default"}}})
        config_path.write_text(before)

        result = self.run_entrypoint(BOLT12_PAY_INITIAL_PASSWORD=INITIAL_PASSWORD)
        assert result.returncode == 0, result.stderr
        assert ready.exists()
        assert config_path.read_text() == before

    def test_fresh_install_requires_opt_in_even_when_lnd_is_available(self):
        for url in ("", "https://lnd.test:8080"):
            with self.subTest(lnd_configured=bool(url)):
                self.config_path.unlink(missing_ok=True)
                result = self.run_entrypoint(LND_REST_URL=url)
                assert result.returncode == 0, result.stderr
                current = json.loads(self.config_path.read_text())
                backend = current["lightning_backend"]
                assert backend["active"] is None
                assert backend["lnd"] == {"enabled": False, "removed": True, "access_requested": False}
                assert self.run_entrypoint(LND_REST_URL="https://lnd.test:8080").returncode == 0
                assert json.loads(self.config_path.read_text()) == current

    def test_enabling_bootstrap_preserves_legacy_environment_password(self):
        config_path, ready = self.config_path, self.ready
        result = self.run_entrypoint(BOLT12_PAY_INITIAL_PASSWORD=INITIAL_PASSWORD, PAY_UI_PASSWORD="legacy-password")
        assert result.returncode == 0, result.stderr
        assert ready.exists()
        encoded = json.loads(config_path.read_text())["ui_password_hash"]
        assert ui_password.is_argon_hash(encoded)
        assert ui_password.verify_ui_password("legacy-password", encoded)
        assert not ui_password.verify_ui_password(INITIAL_PASSWORD, encoded)

    def test_explicit_empty_password_stops_startup(self):
        ready = self.ready
        result = self.run_entrypoint(BOLT12_PAY_INITIAL_PASSWORD=" ")
        assert result.returncode != 0
        assert "initial BOLT12 Pay password is empty" in result.stderr
        assert not ready.exists()

    def test_standalone_install_keeps_normal_setup_without_opt_in(self):
        config_path, ready = self.config_path, self.ready
        config_path.write_text('{"ui_password_hash": ""}')
        result = self.run_entrypoint()
        assert result.returncode == 0, result.stderr
        assert ready.exists()
        assert json.loads(config_path.read_text())["ui_password_hash"] == ""
