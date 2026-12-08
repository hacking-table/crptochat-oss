# ▓▒░ CRPTOCHAT ░▒▓

*English overview. The full manual is in Portuguese: [README.md](README.md).*

An end-to-end encrypted terminal chat with a blind relay server and peer-to-peer
file transfer. The server only forwards encrypted blobs: it cannot read
conversations and, by default, keeps no history at all.

![crptochat](docs/screenshot.svg)

- **Real E2EE**: keys are created on, and never leave, the clients.
- **No history by default**: messages live only in the RAM of whoever is
  online. Private channels can opt into an encrypted, time-limited history
  protected by the channel password.
- **Post-quantum layer**: ML-KEM-768 (FIPS 203) mixed into the Double Ratchet
  root and into offline messages, in the style of Signal's PQXDH.
- **Key transparency**: an append-only Merkle log of every `nick → key`
  binding, verified by clients, with gossip, independent auditors and
  co-signing witnesses. See [Key transparency](#key-transparency).
- **Open and private channels** (private ones use a password that never
  reaches the server).
- **Permanent nicknames**: each nick is bound to an Ed25519 key and can never be
  taken by anyone else.
- **Encrypted voice messages and files**, relayed without being stored, or sent
  directly with `--p2p`.
- **Signed updates**: Ed25519-signed release manifest, per-file SHA-256, no
  downgrades.
- **Browser client (beta)**: the same Python client running on Pyodide +
  xterm.js, with a weaker trust model (see [Limits](#known-limits)).
- **Cyberpunk TUI** built with Textual.

License: MIT. Privacy policy (Portuguese): [PRIVACIDADE.md](PRIVACIDADE.md).

## Quick start

Requires Python 3.10+.

```bash
git clone https://github.com/hacking-table/crptochat-oss.git
cd crptochat-oss
python3 -m venv .venv && . .venv/bin/activate
pip install .
```

This installs four commands: `crptochat` (client), `crptochat-server`,
`crptochat-dash` (operator dashboard) and `crptochat-admin` (administration).

**Prebuilt client** (Linux and macOS): every release is published at
[hacking-table/crptochat-client/releases](https://github.com/hacking-table/crptochat-client/releases)
with an `install.sh` that embeds the release signing public key.

```bash
curl -fsSLO --proto '=https' https://github.com/hacking-table/crptochat-client/releases/latest/download/install.sh && sh install.sh
```

The installer verifies the Ed25519 signature of the `RELEASE` manifest and the
SHA-256 of the binary against it. Missing or invalid signature, wrong key, or a
mismatching binary: **nothing is installed**. It also refuses releases older
than the installed one. Check that the key fingerprint it prints matches:

`SHA256 aae1 82c8 5665 f874 fab6 a97e 93c5 333b aae8 ce15 7090 f247 c9e7 e2e6 f9d2 3890`

### Server

```bash
crptochat-server --port 7777 --data /var/lib/crptochat
# or
docker compose up -d --build && docker logs crptochat
```

On first start the server creates a self-signed TLS certificate and prints its
SHA-256 fingerprint. Give that fingerprint to your users out of band; clients
connect with `crptochat YOUR_HOST --pin FINGERPRINT`. Use `--reg-token` to
require a token for new registrations.

### Client

```bash
crptochat chat.example.org --pin SHA256...      # asks for nick and passphrase
crptochat chat.example.org:7777 -n neo -j '#lobby'
```

The first time a nick is used, the client creates its identity key, encrypted
with your passphrase, under `~/.config/crptochat/identities/`. **Back it up**:
losing the key or the passphrase loses the nick forever.

## Security model

| Primitive | Use |
|---|---|
| Ed25519 | nick identity; signs the login, the session key and every channel message |
| X25519 | session key, **new on every login**, discarded on disconnect |
| ChaCha20-Poly1305 | authenticated encryption of messages and files |
| HKDF-SHA256 / HMAC-SHA256 | key derivation and ratchets |
| scrypt (N=2¹⁵) | local identity passphrase and private-channel passwords |
| ML-KEM-768 (FIPS 203) | post-quantum layer for direct and offline messages |

Everything comes from the [`cryptography`](https://cryptography.io) library; no
home-made ciphers.

- **Direct messages**: Double Ratchet over ephemeral X25519 session keys, each
  signed by the identity key, with ML-KEM-768 mixed into the root
  (`RK, CK = HKDF(salt=RK, DH ‖ ss_ML-KEM)`). Tampered, replayed or stale
  envelopes are rejected without advancing the chain. Leaking the identity
  key does not open past messages, and the ratchet heals after a state
  compromise.
- **Offline messages**: X3DH-style signed and one-time prekeys, with the
  PQXDH-style ML-KEM mix. Once a client has seen a contact's post-quantum key,
  it refuses to send without it, so a server that strips it is caught. The
  server stores only the recipient, time and bytes; it does not learn who left
  the message.
- **Channels**: per-member sender-key hash ratchets, distributed over the
  pairwise channel. Late joiners cannot read earlier messages (unless a
  private channel has opted into history); chains rotate when someone leaves. Private channels derive both an access token (the
  server stores only its hash) and a separate key-wrapping key from the
  password.
- **Transport**: TLS 1.3 only, with the server certificate pinned on first
  use, as with SSH.
- **Length hiding**: payloads are padded to the next power of two up to 4 KiB,
  then to 64-byte multiples.

### Identity verification

Each contact's key is pinned on first use (TOFU). If it changes, direct
messages are blocked **in both directions** until the user compares the safety
number out of band (`/whois`, `/verify`). Safety numbers use iterated hashing,
like Signal's.

### Key transparency

TOFU alone leaves one gap: a malicious server can hand out its own key on the
very first contact. crptochat closes it with key transparency, designed in
[ADR 0001](docs/adr/0001-transparencia-de-chaves.md) (Portuguese):

- **Log (phase 1).** The server keeps a public, append-only log of
  `nick → key` bindings using the Certificate Transparency Merkle tree
  (RFC 9162). Signed tree heads use a dedicated Ed25519 log key. The first
  entry for a nick is final: a second entry is itself proof of misbehaviour.
- **Client checks (phase 2).** Clients pin the log key, verify every new head
  for consistency, read the whole log and build a local `nick → first key`
  index. A contact key that contradicts the log is blocked like a changed key;
  a second entry for **your own** nick raises an impersonation alert.
- **Gossip and auditors (phase 3).** Messages occasionally carry, end to end
  encrypted, the last head the sender saw, so split views are detected between
  contacts. Anyone can run `python -m crptochat.kt audit` to follow a log and
  publish the heads it saw.
- **Witnesses (phase 5a).** Independent witnesses co-sign heads they have
  verified. Clients can require a quorum, which detects split views without
  waiting for gossip.
- **Private index (phase 5b).** Entries are indexed by an ECVRF
  (RFC 9381) output instead of the nick, so reading the log does not reveal
  the user list. The server proves each nick's index with a VRF proof.

Clients verify the log from version 1.22.0 onwards. The red-team lab
reproduces the first-contact MITM on a single server (scenario S2b) and shows
it is now rejected (`kt_conflict`).

## Red-team lab and security checks

[`lab/redteam/`](lab/redteam/README.md) runs the server and the network as the
attacker against the real client, on localhost only: recording all frames,
first-contact MITM, key swaps, TLS proxying, bit flips and replays, ML-KEM
stripping, channel replays.

Every push and PR, and a weekly schedule, run
[`security.yml`](.github/workflows/security.yml):

| Check | Fails on |
|---|---|
| Bandit and Semgrep (SAST) | any finding (reviewed exceptions are annotated) / ERROR findings |
| pip-audit | known vulnerable dependencies |
| gitleaks | secrets anywhere in git history |
| Trivy | HIGH/CRITICAL CVEs with a fix in the server image |
| Protocol fuzzing | any unexpected exception, both hostile clients vs. server and hostile server vs. client |

## Known limits

We prefer to state them plainly:

- **Metadata is visible to the server**: IPs, who is online, channel
  membership, timing and approximate sizes. There is no cover traffic or
  random delay.
- **First-contact MITM with two servers** (lab scenario S2: the attacker runs
  one server per side and relays between them, rewriting the gossiped heads)
  is not caught by the log alone. Comparing safety numbers out of band, or
  comparing heads with other people or an auditor, still catches it.
- **Open channels are open**: anyone who registers a nick, including the
  operator, can join and read from then on.
- **Weak channel passwords** can be brute-forced offline by whoever controls the
  server.
- **The browser client** loads its code from the website on every visit and
  validates `wss://` only through browser CAs, without `--pin`. It has no
  ML-KEM, voice or P2P.
- **No independent audit yet.** The code has not been reviewed by a third
  party. If you can help with that, please get in touch.

## Contributing and reporting vulnerabilities

Pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md) (Portuguese).
Protocol and cryptography changes need tests and a threat-model description.

**Do not open public issues for vulnerabilities.** Use GitHub's Private
Vulnerability Reporting, as described in [SECURITY.md](SECURITY.md).
