"""The other end of e2e.mjs: a client like the terminal's (ML-KEM from OpenSSL),
driven by lines of JSON on stdin and answering on stdout.

    python3 web/e2e_peer.py <port> <nick>
"""

import asyncio
import json
import os
import sys

from crptochat import crypto
from crptochat.client import ChatClient
from crptochat.store import Identity, Store


def say(**what) -> None:
    print(json.dumps(what), flush=True)


async def main(port: int, nick: str) -> None:
    def event(kind, data):
        if kind == "message" and not data["mine"]:
            say(got=data["text"], buffer=data["buffer"])

    client = ChatClient("127.0.0.1", port, Identity.create(nick, "senha-do-par"), Store(f"127.0.0.1:{port}"),
                        event, tls=False, download_dir=os.path.join(os.environ["CRPTOCHAT_HOME"], "dl"))
    task = asyncio.create_task(client.run())
    while not client.online:
        await asyncio.sleep(0.05)
    say(online=True, openssl=crypto.HAS_MLKEM)
    while line := await asyncio.to_thread(sys.stdin.readline):
        ask = json.loads(line)
        try:
            if "send" in ask:
                await client.send_dm(ask["to"], ask["send"])
                say(sent=ask["send"])
            else:                       # is the ML-KEM secret of both ends in the root?
                peer = client.peers.get(ask["pq"].lower())
                ratchet = peer and peer._cur["dr"]
                say(pq=bool(ratchet and ratchet.pq_sent and ratchet.pq_received))
        except Exception as exc:        # told to the test, which fails with it
            say(error=str(exc))
    await client.close()
    task.cancel()


asyncio.run(main(int(sys.argv[1]), sys.argv[2]))
