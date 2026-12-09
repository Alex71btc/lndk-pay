"""Regression guards for native log destinations and known source-level leaks."""
import asyncio
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from backend import lndk_supervisor


class LndkLogPrivacyTests(unittest.TestCase):
    def test_managed_command_overrides_native_logging_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            cert = path / 'cert'
            macaroon = path / 'macaroon'
            cert.touch()
            macaroon.touch()
            with patch.dict(os.environ, {
                'LND_GRPC_ADDRESS': 'https://node.example:10009',
                'LND_TLS_CERT_PATH': str(cert),
                'LND_MACAROON_PATH': str(macaroon),
                'LNDK_DATA_DIR': directory,
            }):
                command = lndk_supervisor._command()
            self.assertIn('--log-level=error', command)
            self.assertIn('--log-file=/dev/null', command)
            self.assertIn(f'--data-dir={directory}', command)
            self.assertIn('--grpc-host=127.0.0.1', command)
            self.assertEqual(len([arg for arg in command if arg.startswith('--log-file=')]), 1)

    def test_real_child_output_is_discarded_without_touching_existing_log(self):
        # Exercise the actual supervisor and process boundary, not a mocked Popen.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            cert = path / 'cert'
            macaroon = path / 'macaroon'
            cert.touch()
            macaroon.touch()
            old_log = path / 'lndk.log'
            old_log.write_text('existing log\n')
            child = path / 'fake-lndk'
            marker = 'SYNTHETIC_PAYMENT_PROOF_PAYER_NOTE_9246'
            child.write_text(
                f'#!{sys.executable}\n'
                'import sys\n'
                'from pathlib import Path\n'
                'args = dict(arg.split("=", 1) for arg in sys.argv[1:])\n'
                f'print({marker!r}, flush=True)\n'
                f'print({marker!r}, file=sys.stderr, flush=True)\n'
                'with open(args["--log-file"], "a") as log:\n'
                f'    log.write({marker!r})\n'
                'Path(args["--data-dir"], "child-ran").touch()\n'
                'sys.exit(23)\n'
            )
            child.chmod(0o700)
            script = '''
import asyncio
from backend.lndk_supervisor import LndkSupervisor
async def verify():
    return True
async def main():
    supervisor = LndkSupervisor(lambda: True, verify)
    try:
        await supervisor.reconcile()
        assert await supervisor.process.wait() == 23
        supervisor.verify = lambda: asyncio.sleep(0, result=False)
        await supervisor.reconcile()
        assert supervisor.process is None
    finally:
        await supervisor.close()
asyncio.run(main())
'''
            result = subprocess.run(
                [sys.executable, '-c', script],
                env={**os.environ, 'LNDK_SERVER': str(child),
                     'LND_GRPC_ADDRESS': 'https://node.example:10009',
                     'LND_TLS_CERT_PATH': str(cert), 'LND_MACAROON_PATH': str(macaroon),
                     'LNDK_DATA_DIR': directory,
                     'PYTHONPATH': str(Path(__file__).resolve().parents[1])},
                capture_output=True, text=True, timeout=15, check=True,
            )
            self.assertTrue((path / 'child-ran').exists())
            self.assertNotIn(marker, result.stdout + result.stderr)
            self.assertIn('[LNDK] Process started', result.stdout)
            self.assertIn('[LNDK] Exited: code=23', result.stdout)
            self.assertEqual(old_log.read_text(), 'existing log\n')

    def test_native_rpc_logs_are_operation_only_and_rpc_proofs_are_preserved(self):
        source = (Path(__file__).resolve().parents[2] / 'src/server.rs').read_text()
        for operation in ('PayOffer', 'DecodeInvoice', 'GetInvoice', 'PayInvoice', 'CreateOffer'):
            self.assertIn(f'log::info!("Received {operation} request.");', source)
        self.assertNotIn('"Received a request: {:?}"', source)
        self.assertNotIn('Payment succeeded with preimage:', source)
        self.assertIn('payment_preimage: payment.payment_preimage', source)
        self.assertIn('payment_preimage: invoice.payment_preimage', source)

    def test_native_trace_paths_do_not_dump_known_sensitive_objects(self):
        root = Path(__file__).resolve().parents[2] / 'src'
        for filename, forbidden in {
            'offers/lnd_requests.rs': ('hex::encode(resp.preimage)', '"Payment request: {:?}"', '"Decoded payment request: {:?}"'),
            'offers/client_impls.rs': ('Payment with preimage',),
            'offers/handler.rs': ('through path {:?}', 'Received an invoice error: {error}', 'Error creating invoice: {e}'),
            'onion_messenger.rs': ('Sent outgoing onion message {msg:?}',),
        }.items():
            with self.subTest(filename=filename):
                source = (root / filename).read_text()
                for snippet in forbidden:
                    self.assertNotIn(snippet, source)
        self.assertIn('None => LevelFilter::Info,', (root / 'lib.rs').read_text())


class LndkLifecycleLogTests(unittest.IsolatedAsyncioTestCase):
    async def test_start_failure_only_reports_exception_type(self):
        supervisor = lndk_supervisor.LndkSupervisor(lambda: True, self.verify)
        with (patch.object(lndk_supervisor, '_command', return_value=['lndk']),
              patch.object(asyncio, 'create_subprocess_exec', side_effect=OSError('PRIVATE_MARKER')),
              patch('builtins.print') as output):
            await supervisor.reconcile()
        output.assert_called_once_with('[LNDK] Start failed: OSError', flush=True)
        self.assertIsNone(supervisor.process)

    @staticmethod
    async def verify():
        return True
