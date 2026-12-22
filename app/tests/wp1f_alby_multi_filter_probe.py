"""Opt-in anonymous live Alby probe; no AUTH, EVENT, private data or app startup."""
import asyncio
import json
import secrets
import time

from coincurve import PrivateKey
from backend.zap_relay_security import connect_public_zap_relay

URL = "wss://relay.getalby.com/v1"


def random_public_key():
    return PrivateKey().public_key.format(compressed=True)[1:].hex()


async def probe(label, requests):
    # Same synthetic service key across all variants; fresh subscription IDs.
    subs = {secrets.token_hex(8): filters for filters in requests}
    terminal = {}
    frames = []
    try:
        async with asyncio.timeout(7):
            async with await connect_public_zap_relay(URL, open_timeout=2.5, close_timeout=0.2) as ws:
                for sub, filters in subs.items():
                    await ws.send(json.dumps(["REQ", sub, *filters]))
                for _ in range(12):
                    data = json.loads(await ws.recv())
                    if not isinstance(data, list) or not data:
                        continue
                    kind = data[0]
                    if kind in ("EOSE", "CLOSED") and len(data) > 1 and data[1] in subs:
                        terminal[data[1]] = kind
                        # Do not log arbitrary remote text, IDs, keys or event payloads.
                        frames.append(kind)
                    elif kind in ("NOTICE", "AUTH"):
                        frames.append(kind)
                    if len(terminal) == len(subs):
                        break
    except TimeoutError:
        frames.append("TIMEOUT")
    except Exception as exc:
        frames.append(type(exc).__name__)
    print(label, "frames=" + ",".join(frames), f"terminal={len(terminal)}/{len(subs)}", flush=True)
    return bool(terminal) or "NOTICE" in frames or "AUTH" in frames


async def main():
    wallet = random_public_key()
    clients = [random_public_key(), random_public_key()]
    def filt(authors):
        return {"kinds": [23194], "authors": authors, "#p": [wallet], "since": int(time.time()) - 30}
    singles = [filt([client]) for client in clients]
    if not await probe("single-client", [[singles[0]]]):
        print("Remaining variants not run: no anonymous protocol response", flush=True)
        return
    await probe("two-clients-one-wallet-combined", [[filt(clients)]])
    await probe("two-filters-one-REQ", [singles])
    await probe("two-subscriptions", [[single] for single in singles])


if __name__ == "__main__":
    asyncio.run(main())
