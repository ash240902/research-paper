# Ephemeral Messaging Demo — Line-by-Line README

## What this is

A small, real (not simulated) implementation of the three properties that
make apps like Signal "ephemeral":

1. **Forward secrecy** — a brand-new key pair is generated for every
   session, so recovering one session's key later doesn't expose past
   sessions.
2. **Authenticated encryption** — messages are encrypted in a way that
   also detects tampering (AES-256-GCM).
3. **Secure key erasure** — once a session or message expires, its key
   is overwritten with zeros in memory, not just "deleted" as a Python
   reference.

This demo is intentionally scoped to the *cryptographic* meaning of
"ephemeral." It does **not** model a marketplace, a trade, escrow, or
identity verification — those were dropped, since they're not needed to
illustrate the concept and belong to a different (and non-consenting)
part of the original brief.

## Requirements

```bash
pip install cryptography --break-system-packages
```

## Running it

```bash
python3 ephemeral_messaging.py
```

Expected output: Alice and Bob exchange an encrypted message, a tamper
check fails on purpose (proving the authentication works), both sessions
wipe their keys, and a "disappearing message" becomes unreadable after
its 2-second TTL expires.

---

## Line-by-line walkthrough

### Imports

```python
import os
import time
import ctypes
```
- `os` — used for `os.urandom(12)`, a cryptographically secure random
  nonce generator (pulls from the OS's CSPRNG, e.g. `/dev/urandom`).
- `time` — used for `time.monotonic()`, a clock that only moves forward
  and isn't affected by system clock changes, which is what you want for
  measuring elapsed time for a TTL.
- `ctypes` — lets Python call into C-level memory functions. We use it to
  get the real memory address of a Python `bytearray` so we can zero it
  in place (see `secure_zero` below).

```python
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
```
X25519 is a standard elliptic-curve Diffie-Hellman algorithm (Curve25519).
Two parties can each generate a keypair, exchange only their *public*
keys, and independently compute the same shared secret — this is the
mathematical basis of forward secrecy: the secret never travels over the
network.

```python
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
```
`HKDF` (HMAC-based Key Derivation Function) takes the raw Diffie-Hellman
output — which has some structure and isn't safe to use directly as a
key — and "stretches" it into a uniformly random 256-bit key using
SHA-256 internally.

```python
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
```
AES-GCM is an **AEAD** (Authenticated Encryption with Associated Data)
cipher: it encrypts *and* produces a tag that lets the receiver detect
any modification to the ciphertext.

---

### `secure_zero(buf)`

```python
def secure_zero(buf: bytearray) -> None:
    length = len(buf)
    addr = (ctypes.c_char * length).from_buffer(buf)
    ctypes.memset(ctypes.addressof(addr), 0, length)
```
- `len(buf)` — how many bytes to wipe.
- `(ctypes.c_char * length).from_buffer(buf)` — creates a ctypes array
  view that points at the *same underlying memory* as the Python
  `bytearray`, rather than copying it.
- `ctypes.addressof(addr)` — gets the raw memory address of that view.
- `ctypes.memset(address, 0, length)` — the C standard library call that
  overwrites `length` bytes at `address` with the value `0`. This is the
  same primitive OpenSSL's `OPENSSL_cleanse` and similar "secure wipe"
  functions are built on.

This only works because we used a mutable `bytearray` for key material
throughout the file instead of an immutable `bytes` object — Python
`bytes` cannot be modified in place, so this technique doesn't apply to
them.

---

### `EphemeralSession`

```python
class EphemeralSession:
    def __init__(self, label: str):
        self.label = label
        self._private_key = X25519PrivateKey.generate()
        self.public_key = self._private_key.public_key()
        self._session_key: bytearray | None = None
        self._closed = False
```
- `label` — just a human-readable name for demo printouts (e.g. `"Alice"`).
- `X25519PrivateKey.generate()` — generates a fresh random private key
  using the OS CSPRNG under the hood. Calling this again later (a new
  session) gives a completely unrelated key — this is what makes each
  session forward-secret from the others.
- `self.public_key` — the corresponding public key, safe to share.
- `self._session_key` — starts as `None`; populated once the DH exchange
  happens.
- `self._closed` — a guard flag so encrypt/decrypt can't be called after
  the key has been wiped.

```python
    def derive_session_key(self, peer_public_key: X25519PublicKey) -> None:
        shared_secret = self._private_key.exchange(peer_public_key)
        derived = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"ephemeral-messaging-demo-v1",
        ).derive(shared_secret)
        self._session_key = bytearray(derived)
```
- `self._private_key.exchange(peer_public_key)` — performs the actual
  elliptic-curve Diffie-Hellman computation. Both Alice and Bob, running
  this with each other's public key, arrive at the identical
  `shared_secret` — without ever transmitting it.
- `HKDF(... length=32 ...)` — 32 bytes = 256 bits, the key size AES-256
  needs.
- `info=b"ephemeral-messaging-demo-v1"` — a fixed "context" string mixed
  into the derivation. Its purpose is domain separation: if this same
  shared secret were ever reused to derive a *different* kind of key
  elsewhere in a larger system, changing `info` would produce an
  unrelated key, preventing cross-protocol key reuse bugs.
- `bytearray(derived)` — copied into a mutable buffer specifically so it
  can later be passed to `secure_zero`.

```python
    def encrypt(self, plaintext: str) -> tuple[bytes, bytes]:
        if self._closed:
            raise RuntimeError("Session already closed — key material wiped")
        aesgcm = AESGCM(bytes(self._session_key))
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
        return nonce, ciphertext
```
- Guard clause: refuse to encrypt if `close()` already ran.
- `AESGCM(bytes(self._session_key))` — constructs the cipher object.
  `bytes(...)` makes a temporary immutable copy because the underlying
  library expects `bytes`, not `bytearray` — the *canonical* copy we
  control and wipe is still the `bytearray` in `self._session_key`.
- `os.urandom(12)` — AES-GCM's standard nonce length is 12 bytes (96
  bits). It must be unique per encryption under the same key — reusing a
  nonce with GCM catastrophically breaks its security guarantees, so we
  generate a fresh random one every call.
- `aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)` — the `None`
  is the "associated data" parameter (extra data you want authenticated
  but not encrypted, e.g. a header) — unused here.
- Returns `(nonce, ciphertext)`: both need to be sent to the receiver;
  the nonce isn't secret, just single-use.

```python
    def decrypt(self, nonce: bytes, ciphertext: bytes) -> str:
        if self._closed:
            raise RuntimeError("Session already closed — key material wiped")
        aesgcm = AESGCM(bytes(self._session_key))
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode("utf-8")
```
Mirror of `encrypt`. `aesgcm.decrypt` will raise
`cryptography.exceptions.InvalidTag` if the ciphertext or nonce don't
match what was authenticated — this is what powers the tamper-check in
the demo.

```python
    def close(self) -> None:
        if self._session_key is not None:
            secure_zero(self._session_key)
            self._session_key = None
        self._closed = True
```
- Wipes the key bytes in place, then drops the reference so the
  (now-zeroed) buffer can be garbage collected.
- Sets `_closed = True` so any further `encrypt`/`decrypt` call is
  rejected rather than silently failing or reusing stale state.

---

### `DisappearingMessage`

```python
class DisappearingMessage:
    def __init__(self, nonce, ciphertext, key, ttl_seconds):
        self._nonce = nonce
        self._ciphertext = ciphertext
        self._key = bytearray(key)
        self._created_at = time.monotonic()
        self._ttl = ttl_seconds
        self._expired = False
```
Stores everything needed to decrypt later (`nonce`, `ciphertext`), a
*copy* of the key in a mutable buffer, the creation timestamp, and how
long it's allowed to live.

```python
    def _maybe_expire(self) -> None:
        if self._expired:
            return
        if time.monotonic() - self._created_at >= self._ttl:
            self._expire()
```
Lazily checks expiry only when someone tries to read the message —
there's no background timer thread; the check just compares "now" minus
"created" against the TTL.

```python
    def _expire(self) -> None:
        secure_zero(self._key)
        self._expired = True
```
Same wipe technique as before — this is the actual enforcement mechanism.
After this runs, the key bytes are gone; there is no "undo."

```python
    def read(self) -> str:
        self._maybe_expire()
        if self._expired:
            raise RuntimeError("Message expired: decryption key was wiped")
        aesgcm = AESGCM(bytes(self._key))
        plaintext = aesgcm.decrypt(self._nonce, self._ciphertext, None)
        return plaintext.decode("utf-8")
```
Checks/triggers expiry first, then either raises or decrypts normally.

---

### `demo()`

Walks through: (1) two parties generating keys, (2) exchanging public
keys and deriving a shared session key independently, (3) one encrypted
message round-trip, (4) a deliberate bit-flip to prove tampering is
detected, (5) closing both sessions and confirming keys are wiped, and
(6) a short-TTL disappearing message that becomes unreadable after 2
seconds.

## What a production version would add (not included here)

- A **double ratchet** (like Signal's) so *every message*, not just every
  session, gets a fresh key — protecting messages sent after a key
  compromise too ("post-compromise security"), not just before it.
- Replay protection and out-of-order message handling.
- Authenticated identity keys (so you know you're talking to the right
  person, not just *someone* who did a DH exchange with you —
  man-in-the-middle protection).
- Secure storage of any at-rest state (this demo is memory-only).
