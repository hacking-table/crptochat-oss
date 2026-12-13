"""Coverage-guided fuzzing (Atheris / libFuzzer) of the parsers that read bytes
from the network or from a download: protocol frames, the signed update
manifest, message padding, base64 fields, durations and sealed blobs.

Each input picks one target with its first byte. A target may only fail with
the error it documents (ProtocolError, UpdateError, CryptoError, ValueError);
anything else is a crash. Where a value is accepted, it must also survive the
round trip through its encoder, so a parser that accepts something its own
writer would never produce is caught as well.

    pip install --require-hashes -r requirements/fuzz.txt && pip install --no-deps -e .
    python fuzz/fuzz_parsers.py -max_total_time=60          # one minute
    python fuzz/fuzz_parsers.py crash-<hash>                # replay a finding

tests/test_fuzz.py is the other half: it drives the whole server and client
with hostile frames, without coverage guidance.
"""

import sys

import atheris

with atheris.instrument_imports():
    from crptochat import crypto, protocol, update


def expect(ok: bool, what: str = "property broken") -> None:
    """assert that survives python -O"""
    if not ok:
        raise AssertionError(what)


def frame(data: bytes) -> None:
    try:
        obj = protocol.decode(data)
    except protocol.ProtocolError:
        return
    expect(isinstance(obj, dict) and isinstance(obj["t"], str))
    again = protocol.decode(protocol.encode(obj))
    expect(repr(again) == repr(obj), f"round trip changed {obj!r} into {again!r}")      # repr: NaN != NaN


def manifest(data: bytes) -> None:
    try:
        info = update.parse_manifest(data)
    except update.UpdateError:
        return
    expect(set(info) == {"version", "commit", "built", "files"})
    expect(isinstance(info["built"], int) and info["built"] >= 0)
    lines = data.decode("ascii").removesuffix("\n").split("\n")
    expect(len(info["files"]) == len(lines) - 4, "a file line was dropped or merged")
    rebuilt = update.make_manifest(info["version"], info["commit"], info["built"], info["files"])
    expect(update.parse_manifest(rebuilt) == info)


def padding(data: bytes) -> None:
    try:
        plain = crypto.unpad(data)
    except crypto.CryptoError:
        pass
    else:
        expect(data.startswith(plain) and data[len(plain)] == 0x80)
        expect(not any(data[len(plain) + 1:]), "only zeros may follow the marker")
    padded = crypto.pad(data)
    expect(len(padded) == crypto.padded_size(len(data)) and crypto.unpad(padded) == data)


def base64_field(data: bytes) -> None:
    text = data.decode("latin-1")
    try:
        raw = protocol.b64d(text)
    except protocol.ProtocolError:
        return
    expect(protocol.b64d(protocol.b64e(raw), len(raw)) == raw)


def duration(data: bytes) -> None:
    try:
        seconds = protocol.parse_duration(data.decode("utf-8", "replace"))
    except ValueError:
        return
    expect(0 <= seconds <= protocol.MAX_TTL)
    if seconds:
        expect(protocol.parse_duration(protocol.format_duration(seconds)) == seconds)


KEY = bytes(range(32))


def sealed(data: bytes) -> None:
    try:
        crypto.unseal(KEY, data, b"fuzz")
    except crypto.CryptoError:
        return
    expect(False, "forged ciphertext accepted")


TARGETS = [frame, manifest, padding, base64_field, duration, sealed]


def test_one_input(data: bytes) -> None:
    if data:
        TARGETS[data[0] % len(TARGETS)](data[1:])


def main() -> None:
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
