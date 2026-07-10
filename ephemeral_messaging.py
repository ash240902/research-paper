"""
Ephemeral Messaging Demo
========================
A minimal, real implementation of the three properties that make messaging
apps like Signal "ephemeral": (1) forward secrecy via fresh Diffie-Hellman
keys per session, (2) authenticated encryption so tampering is detected,
and (3) secure erasure of key material so it cannot be recovered from
memory after use. This is a teaching demo, not a production protocol —
see the README for what a real deployment would add (double-ratchet,
replay protection, out-of-order delivery, etc.).

No network code, no marketplace logic, no "trade" semantics. This purely
demonstrates the cryptographic ephemerality concept referenced in
Section 3 of the paper, from the defender/protocol-design side.
"""

import os
import time
import ctypes

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def secure_zero(buf: bytearray) -> None:
    """
    Overwrite a bytearray's contents in place with zeros.

    Python strings/bytes are immutable and can be copied around by the
    interpreter, so true secure erasure is hard to guarantee at the
    language level. Using a mutable bytearray + ctypes.memset gives us
    a best-effort in-place overwrite: we get the buffer's real memory
    address and write zeros directly into it, rather than creating a
    new zeroed object and letting the old one wait for garbage collection.
    """
    length = len(buf)
    addr = (ctypes.c_char * length).from_buffer(buf)
    ctypes.memset(ctypes.addressof(addr), 0, length)


class EphemeralSession:
    """
    One ephemeral, forward-secret messaging session between two parties.

    Each session:
      - generates a brand new X25519 keypair (never reused across sessions)
      - derives a symmetric key via HKDF over the shared secret
      - encrypts/decrypts messages with AES-256-GCM (authenticated encryption)
      - wipes the derived key from memory as soon as the session ends
    """

    def __init__(self, label: str):
        # label is just for demo logging (e.g. "Alice"), not sent anywhere
        self.label = label
        # A fresh private key is generated for THIS session only.
        # It is never written to disk and never reused, so compromising
        # it later (e.g. if the device is seized) does not expose any
        # past session — this is what "forward secrecy" means.
        self._private_key = X25519PrivateKey.generate()
        self.public_key = self._private_key.public_key()
        self._session_key: bytearray | None = None
        self._closed = False

    def derive_session_key(self, peer_public_key: X25519PublicKey) -> None:
        """
        Run the Diffie-Hellman exchange and derive a symmetric key.

        Both parties compute the same shared secret without ever
        transmitting it. HKDF then stretches/whitens that raw ECDH
        output into a well-distributed 256-bit AES key.
        """
        shared_secret = self._private_key.exchange(peer_public_key)
        derived = HKDF(
            algorithm=hashes.SHA256(),
            length=32,  # 256-bit key for AES-256-GCM
            salt=None,
            info=b"ephemeral-messaging-demo-v1",
        ).derive(shared_secret)
        self._session_key = bytearray(derived)

    def encrypt(self, plaintext: str) -> tuple[bytes, bytes]:
        """
        Encrypt a message under the session key.
        Returns (nonce, ciphertext). The nonce must never be reused
        with the same key, so we generate a fresh random 12-byte nonce
        per message (AES-GCM's standard nonce size).
        """
        if self._closed:
            raise RuntimeError("Session already closed — key material wiped")
        aesgcm = AESGCM(bytes(self._session_key))
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
        return nonce, ciphertext

    def decrypt(self, nonce: bytes, ciphertext: bytes) -> str:
        """
        Decrypt and authenticate a message. AES-GCM will raise an
        exception if the ciphertext was tampered with, so callers get
        tamper-evidence "for free" rather than silently decrypting
        garbage.
        """
        if self._closed:
            raise RuntimeError("Session already closed — key material wiped")
        aesgcm = AESGCM(bytes(self._session_key))
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode("utf-8")

    def close(self) -> None:
        """
        End the session and destroy the symmetric key.

        This is the "instant session termination" concept from the
        paper, done for real: once close() runs, the AES key bytes are
        overwritten with zeros in memory, and self._session_key is
        dropped. Nothing about this "shreds" data on the wider internet
        (that framing was fictional) — it only guarantees that THIS
        process no longer holds usable key material.
        """
        if self._session_key is not None:
            secure_zero(self._session_key)
            self._session_key = None
        self._closed = True


class DisappearingMessage:
    """
    A message that becomes permanently unreadable after a TTL (time-to-live)
    expires, by discarding its own decryption key — not by relying on any
    remote server to "delete" it. This mirrors how Signal's disappearing
    messages work: the guarantee is enforced by making the key unavailable,
    not by trusting deletion of a copy that may already have been screenshotted
    or logged elsewhere.
    """

    def __init__(self, nonce: bytes, ciphertext: bytes, key: bytes, ttl_seconds: float):
        self._nonce = nonce
        self._ciphertext = ciphertext
        # Store the key in a mutable, zero-able buffer
        self._key = bytearray(key)
        self._created_at = time.monotonic()
        self._ttl = ttl_seconds
        self._expired = False

    def _maybe_expire(self) -> None:
        if self._expired:
            return
        if time.monotonic() - self._created_at >= self._ttl:
            self._expire()

    def _expire(self) -> None:
        secure_zero(self._key)
        self._expired = True

    def read(self) -> str:
        """Attempt to read the message. Raises once the TTL has passed."""
        self._maybe_expire()
        if self._expired:
            raise RuntimeError("Message expired: decryption key was wiped")
        aesgcm = AESGCM(bytes(self._key))
        plaintext = aesgcm.decrypt(self._nonce, self._ciphertext, None)
        return plaintext.decode("utf-8")


def demo() -> None:
    print("=== Ephemeral Messaging Demo ===\n")

    # 1. Two parties each generate a fresh, one-time keypair.
    alice = EphemeralSession("Alice")
    bob = EphemeralSession("Bob")

    # 2. They exchange PUBLIC keys only (this is the only network traffic
    #    a real version of this would send) and each derives the same
    #    shared session key independently.
    alice.derive_session_key(bob.public_key)
    bob.derive_session_key(alice.public_key)

    # 3. Alice encrypts a message; Bob decrypts it.
    nonce, ciphertext = alice.encrypt("Meet at the usual place, 6pm.")
    print("Alice -> Bob (ciphertext, hex):", ciphertext.hex())
    plaintext = bob.decrypt(nonce, ciphertext)
    print("Bob decrypts:", plaintext)

    # 4. Tamper detection: flipping one bit in the ciphertext must cause
    #    decryption to fail loudly rather than return corrupted plaintext.
    tampered = bytearray(ciphertext)
    tampered[0] ^= 0xFF
    try:
        bob.decrypt(nonce, bytes(tampered))
        print("ERROR: tampered message decrypted — this should not happen")
    except Exception:
        print("Tamper check: modified ciphertext correctly rejected\n")

    # 5. Close both sessions — this wipes the AES keys from memory.
    alice.close()
    bob.close()
    print("Both sessions closed; session keys wiped from memory.\n")

    # 6. Disappearing message with a short TTL.
    temp_session = EphemeralSession("Carol")
    temp_peer = EphemeralSession("Dave")
    temp_session.derive_session_key(temp_peer.public_key)
    n2, c2 = temp_session.encrypt("This message will self-destruct in 2 seconds.")
    msg = DisappearingMessage(n2, c2, bytes(temp_session._session_key), ttl_seconds=2)
    temp_session.close()
    temp_peer.close()

    print("Reading disappearing message immediately:", msg.read())
    print("Waiting 2.5 seconds for it to expire...")
    time.sleep(2.5)
    try:
        msg.read()
        print("ERROR: message readable after expiry — this should not happen")
    except RuntimeError as e:
        print("Expiry check:", e)


if __name__ == "__main__":
    demo()
