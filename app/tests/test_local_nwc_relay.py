import asyncio
import os
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock, MagicMock, patch

import httpx

from backend import app as backend, local_nwc_relay, nwc_runtime


class LocalRelayTests(unittest.IsolatedAsyncioTestCase):
    async def test_disabled_has_no_socket_or_child(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(local_nwc_relay, "socket") as sockets:
            relay = local_nwc_relay.LocalNwcRelay()
            relay.start()
            self.assertEqual(relay.status()["state"], "disabled")
            self.assertFalse(relay.supervising)
            await relay.close()
            sockets.socket.assert_not_called()

    async def test_child_restarts_and_stops_with_application(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        binary = directory / "child"
        binary.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "os.fstat(int(sys.argv[1].removeprefix('-listen-fd=')))\n"
            "os.fstat(int(sys.argv[2].removeprefix('-client-fd=')))\n"
            "assert 'FIXTURE_WALLET_CREDENTIAL' not in os.environ\n"
            "initial = json.loads(sys.stdin.readline())\n"
            "assert len(initial['runtime']) == 64\n"
            "print('ready-secured', flush=True)\n"
            "for line in sys.stdin:\n"
            "    assert json.loads(line)['runtime'] == initial['runtime']\n"
            "    print('policy-ok', flush=True)\n",
            encoding="utf-8",
        )
        # Docker tmpfs may be noexec. Invoke the fixture through the existing
        # interpreter, without making /tmp executable or altering production
        # child-launch flags, descriptors, cwd, or environment.
        create_subprocess = asyncio.create_subprocess_exec
        async def launch_fixture(executable, *args, **kwargs):
            self.assertEqual(executable, str(binary))
            return await create_subprocess(sys.executable, executable, *args, **kwargs)
        self.enterContext(patch.object(local_nwc_relay.asyncio, "create_subprocess_exec", side_effect=launch_fixture))
        handle = self.enterContext(open(os.devnull, "rb"))
        client_handle = self.enterContext(open(os.devnull, "rb"))
        self.enterContext(patch.dict(os.environ, {
            "BOLT12_PAY_LOCAL_RELAY_BIN": str(binary),
            "BOLT12_PAY_LOCAL_RELAY_PORT": "19575",
            "FIXTURE_WALLET_CREDENTIAL": "synthetic",
        }))
        grants = []
        relay = local_nwc_relay.LocalNwcRelay(access_pairs=lambda _relay: grants)

        sockets = MagicMock()
        runtime_socket, client_socket = MagicMock(), MagicMock()
        sockets.socket.side_effect = [runtime_socket, client_socket]
        listener = runtime_socket.__enter__.return_value
        listener.fileno.return_value = handle.fileno()
        client_listener = client_socket.__enter__.return_value
        client_listener.fileno.return_value = client_handle.fileno()
        self.enterContext(patch.object(local_nwc_relay, "socket", sockets))
        self.enterContext(patch.object(local_nwc_relay, "RESTART_DELAY", 0.01))
        self.addAsyncCleanup(relay.close)
        relay.start()
        await asyncio.wait_for(relay.wait_ready(), 3)
        self.assertEqual(relay.status()["state"], "ready")
        first = relay._process
        self.assertEqual(relay.confirmed_pair_grants(), ())
        grants.append({"digest": "ab" * 32, "wallet": "11" * 32, "client": "22" * 32})
        self.assertTrue(await relay.refresh_access(required_client="22" * 32))
        self.assertFalse(await relay.refresh_access(required_client="33" * 32))
        self.assertIs(relay._process, first)
        self.assertIn(b'"pairs":[{', relay._sent_policy)
        self.assertEqual(relay.confirmed_pair_grants(), tuple(grants))
        first.kill()
        async with asyncio.timeout(3):
            while relay._process is first or relay.status()["state"] != "ready":
                await asyncio.sleep(0.01)
        second = relay._process
        self.assertNotEqual(first.pid, second.pid)
        self.assertEqual(relay.confirmed_pair_grants(), tuple(grants))
        relay.restart()
        self.assertEqual(relay.status()["state"], "restarting")
        self.assertIsNone(relay.confirmed_pair_grants())
        await asyncio.wait_for(asyncio.gather(relay.refresh_access(), relay.refresh_access()), 3)
        async with asyncio.timeout(3):
            while relay._process is second or relay.status()["state"] != "ready":
                await asyncio.sleep(0.01)
        third = relay._process
        self.assertEqual(relay.confirmed_pair_grants(), tuple(grants))
        self.assertEqual(second.returncode, 0)
        listener.bind.assert_called_once_with(("127.0.0.1", 19575))
        client_listener.bind.assert_called_once_with(("127.0.0.1", 19576))
        await relay.close()
        self.assertEqual(third.returncode, 0)
        self.assertEqual(relay.status()["state"], "stopped")
        self.assertEqual(relay.confirmed_pair_grants(), ())

    async def test_bind_failure_never_launches_child(self):
        with patch.dict(os.environ, {"BOLT12_PAY_LOCAL_RELAY_BIN": "/unused"}):
            relay = local_nwc_relay.LocalNwcRelay()
        sockets = MagicMock()
        sockets.socket.return_value.__enter__.return_value.bind.side_effect = OSError
        with patch.object(local_nwc_relay, "socket", sockets), patch.object(relay, "_serve_once") as launch:
            relay.start()
            await relay._task
            self.assertEqual(relay.status()["state"], "unavailable")
            launch.assert_not_called()
        await relay.close()

    async def test_integrated_connections_park_without_affecting_external_relay(self):
        local_url = "ws://127.0.0.1:18475/"
        external = {"relay_url": "wss://relay.example/v1"}
        integrated = [
            {"relay_url": local_url, "relay_source": "integrated", "relay_access": "pair-v1", "backend_id": "lnd-default"},
            {"relay_url": local_url, "relay_source": "integrated", "relay_access": "pair-v1", "backend_id": "phoenix-fixture"},
        ]
        for item in integrated:
            item["relay_runtime_url"] = "ws://127.0.0.1:18479/"
            item["relay_url"] = "wss://relay.example/"
        runtime = AsyncMock()
        self.addAsyncCleanup(nwc_runtime._stop_all_nwc_tasks)
        with (
            patch.object(nwc_runtime, "_get_server_privkey", return_value="fixture"),
            patch.object(nwc_runtime, "_get_enabled_connections", return_value=[external, *integrated]),
            patch.object(nwc_runtime, "nwc_relay_loop", runtime),
            patch.object(backend.app.state, "local_nwc_relay", None, create=True),
        ):
            await nwc_runtime._start_nwc_tasks()
            await asyncio.gather(*nwc_runtime._nwc_tasks.values())
            runtime.assert_awaited_once_with(external["relay_url"], [external])
            runtime.reset_mock()
            await nwc_runtime._stop_all_nwc_tasks()

            relay = local_nwc_relay.LocalNwcRelay({local_nwc_relay.RELAY_ENABLED_KEY: True})
            relay.url = local_url
            relay._task = asyncio.create_task(asyncio.sleep(60))
            self.addAsyncCleanup(nwc_runtime._cancel_nwc_task, relay._task)
            backend.app.state.local_nwc_relay = relay
            await nwc_runtime._start_nwc_tasks()
            await asyncio.gather(*nwc_runtime._nwc_tasks.values())
            self.assertEqual(runtime.await_count, 2)
            runtime.assert_any_await(external["relay_url"], [external])
            runtime.assert_any_await(local_url, integrated, local_relay=relay)

    async def test_three_pairs_and_external_worker_survive_unchanged_binding_reload(self):
        relay = local_nwc_relay.LocalNwcRelay({local_nwc_relay.RELAY_ENABLED_KEY: True})
        relay.url = "ws://127.0.0.1:18475/"
        relay._task = asyncio.create_task(asyncio.sleep(60))
        self.addAsyncCleanup(nwc_runtime._cancel_nwc_task, relay._task)
        local = [{"id": str(number), "relay_url": relay.url, "relay_source": "integrated",
                  "relay_access": "pair-v1", "backend_id": wallet}
                 for number, wallet in enumerate(("lnd-default", "phoenix-fixture", "phoenix-fixture"))]
        external = {"id": "outside", "relay_url": "wss://relay.example"}

        async def idle(*args, **kwargs):
            await asyncio.Event().wait()

        self.addAsyncCleanup(nwc_runtime._stop_all_nwc_tasks)
        with (
            patch.object(backend.app.state, "local_nwc_relay", relay, create=True),
            patch.object(relay, "refresh_access", new_callable=AsyncMock),
            patch.object(nwc_runtime, "_get_server_privkey", return_value="ready"),
            patch.object(nwc_runtime, "_get_enabled_connections", return_value=[*local, external]) as groups,
            patch.object(nwc_runtime, "nwc_relay_loop", side_effect=idle),
        ):
            await nwc_runtime.start_nwc_runtime()
            before = dict(nwc_runtime._nwc_tasks)
            groups.return_value = [external, *reversed(local)]
            await nwc_runtime.reload_nwc_runtime()
            await nwc_runtime.start_nwc_runtime()
            self.assertEqual(nwc_runtime._nwc_tasks, before)
            groups.return_value = [external, *local[1:]]
            await nwc_runtime.reload_nwc_runtime()
            self.assertIs(nwc_runtime._nwc_tasks[external["relay_url"]], before[external["relay_url"]])
            self.assertIsNot(nwc_runtime._nwc_tasks[None], before[None])

    async def test_status_requires_pay_session_and_is_not_cached(self):
        with patch.dict(os.environ, {}, clear=True):
            relay = local_nwc_relay.LocalNwcRelay()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=backend.app), base_url="http://test",
        ) as client:
            with (
                patch.object(backend.app.state, "local_nwc_relay", relay, create=True),
                patch.object(backend, "_is_pay_ui_configured", return_value=True),
                patch.object(backend, "_is_pay_session_valid", return_value=False) as session,
            ):
                path = "/api/admin/relay/status"
                self.assertEqual((await client.get(path)).status_code, 401)
                session.return_value = True
                response = await client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["state"], "disabled")
                self.assertIn("no-store", response.headers["cache-control"])
