"""Run LNDK only while the persisted LND integration is active."""
import asyncio
import os
from pathlib import Path


POLL_SECONDS = 2
STOP_SECONDS = 10


def _command() -> list[str] | None:
    address = os.getenv("LND_GRPC_ADDRESS", "").strip()
    cert = os.getenv("LND_TLS_CERT_PATH", "").strip()
    macaroon = os.getenv("LND_MACAROON_PATH", "").strip()
    if not address or not cert or not macaroon:
        return None
    if not Path(cert).is_file() or not Path(macaroon).is_file():
        return None
    return [
        os.getenv("LNDK_SERVER", "/usr/local/bin/lndk"),
        f"--address={address}",
        f"--cert-path={cert}",
        f"--macaroon-path={macaroon}",
        f"--data-dir={os.getenv('LNDK_DATA_DIR', '/data/lndk')}",
        # The pinned native binary may log full payment objects, even on errors.
        # Suppress both native log destinations until a reviewed build is shipped.
        "--log-level=error",
        "--log-file=/dev/null",
        "--grpc-host=127.0.0.1",
        f"--grpc-port={os.getenv('LNDK_GRPC_PORT', '7000')}",
    ]


class LndkSupervisor:
    def __init__(self, enabled, verify):
        self.enabled = enabled
        self.verify = verify
        self.process = None
        self.lock = asyncio.Lock()
        self.closed = False

    async def reconcile(self):
        async with self.lock:
            if self.closed or not self.enabled():
                await self._stop()
                return
            if self.process is not None and self.process.returncode is None:
                return
            if self.process is not None:
                print(f"[LNDK] Exited: code={self.process.returncode}", flush=True)
                self.process = None
            if command := _command():
                if await self.verify() and not self.closed and self.enabled():
                    try:
                        self.process = await asyncio.create_subprocess_exec(
                            *command, stdout=asyncio.subprocess.DEVNULL,
                            stderr=asyncio.subprocess.DEVNULL,
                        )
                        print("[LNDK] Process started", flush=True)
                    except OSError as exc:
                        print(f"[LNDK] Start failed: {type(exc).__name__}", flush=True)

    async def run(self):
        while not self.closed:
            try:
                await self.reconcile()
            except (OSError, ValueError):
                # A missing or unreadable config is never a reason to start LNDK.
                async with self.lock:
                    await self._stop()
            await asyncio.sleep(POLL_SECONDS)

    async def close(self):
        self.closed = True
        async with self.lock:
            await self._stop()

    async def _stop(self):
        process = self.process
        if process is not None and process.returncode is None:
            try:
                process.terminate()
                await asyncio.wait_for(process.wait(), timeout=STOP_SECONDS)
            except ProcessLookupError:
                await process.wait()
            except TimeoutError:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                await process.wait()
            print("[LNDK] Process stopped", flush=True)
        self.process = None
