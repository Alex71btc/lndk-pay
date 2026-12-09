import sys
import unittest
from unittest.mock import AsyncMock, Mock, patch

from backend import lndk_supervisor


class LndkSupervisorTests(unittest.IsolatedAsyncioTestCase):
    async def test_inactive_supervisor_reaps_a_running_child(self):
        enabled = Mock(return_value=True)
        supervisor = lndk_supervisor.LndkSupervisor(enabled, AsyncMock(return_value=True))
        self.addAsyncCleanup(supervisor.close)
        command = [sys.executable, "-c", "import time; time.sleep(30)"]
        with patch.object(lndk_supervisor, "_command", return_value=command):
            await supervisor.reconcile()
            child = supervisor.process
            self.assertIsNone(child.returncode)
            enabled.return_value = False
            await supervisor.reconcile()
            self.assertIsNotNone(child.returncode)
            self.assertIsNone(supervisor.process)

    async def test_no_lnd_access_before_opt_in_and_process_stops_on_deactivate(self):
        enabled = Mock(return_value=False)
        verify = AsyncMock(return_value=True)
        process = Mock(returncode=None, wait=AsyncMock())
        start = AsyncMock(return_value=process)
        supervisor = lndk_supervisor.LndkSupervisor(enabled, verify)

        with (patch.object(lndk_supervisor, "_command", return_value=["lndk"]) as command,
              patch.object(lndk_supervisor.asyncio, "create_subprocess_exec", start)):
            await supervisor.reconcile()
            command.assert_not_called()
            verify.assert_not_awaited()
            start.assert_not_awaited()
            enabled.return_value = True
            await supervisor.reconcile()
            start.assert_awaited_once_with(
                "lndk", stdout=lndk_supervisor.asyncio.subprocess.DEVNULL,
                stderr=lndk_supervisor.asyncio.subprocess.DEVNULL,
            )
            enabled.return_value = False
            await supervisor.reconcile()
            process.terminate.assert_called_once()
            process.wait.assert_awaited_once()
            self.assertIsNone(supervisor.process)
            await supervisor.reconcile()
            start.assert_awaited_once()

    async def test_lndk_starts_only_after_verification_and_current_consent(self):
        enabled = Mock(return_value=True)
        verify = AsyncMock(return_value=False)
        supervisor = lndk_supervisor.LndkSupervisor(enabled, verify)
        with (patch.object(lndk_supervisor, "_command", return_value=["lndk"]),
              patch.object(lndk_supervisor.asyncio, "create_subprocess_exec") as start):
            await supervisor.reconcile()
            start.assert_not_awaited()

            async def revoke():
                enabled.return_value = False
                return True

            verify.side_effect = revoke
            await supervisor.reconcile()
            start.assert_not_awaited()
