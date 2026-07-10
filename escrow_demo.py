"""
Multisig Escrow Demo (Freelance Payment)
=========================================
Demonstrates the general mechanics of an M-of-N multisignature escrow,
using the mundane, legal example of a client paying a freelancer, with
a third-party arbitrator available to break disputes.

This is a 2-of-3 scheme:
  - Party A: the Client (pays into escrow)
  - Party B: the Freelancer (gets paid on delivery)
  - Party C: the Arbitrator (only signs if there's a dispute)

Funds release once ANY 2 of the 3 parties sign off, e.g.:
  - Client + Freelancer agree the work is done -> normal release
  - Client + Arbitrator agree to refund a no-show freelancer -> refund
  - Freelancer + Arbitrator agree the client is stonewalling -> release anyway

This demo signs with real Ed25519 keypairs so signature verification is
genuine, but it does not move real money — `release_funds` just prints
what would happen. Wiring this to an actual blockchain or payment API is
out of scope for a teaching demo, and left as an exercise.
"""

from dataclasses import dataclass, field
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.exceptions import InvalidSignature


@dataclass
class Party:
    """One participant in the escrow. Holds a real keypair for signing."""
    name: str
    _private_key: Ed25519PrivateKey = field(default_factory=Ed25519PrivateKey.generate)

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._private_key.public_key()

    def sign(self, message: bytes) -> bytes:
        """Sign an escrow release message with this party's private key."""
        return self._private_key.sign(message)


class MultisigEscrow:
    """
    A simple M-of-N escrow contract simulation.

    threshold: how many valid signatures are required to release funds
    parties: mapping of name -> Party (used to look up public keys for
             verification; in a real system you'd only need public keys,
             not the Party objects themselves)
    """

    def __init__(self, amount: float, currency: str, parties: list[Party], threshold: int):
        if threshold > len(parties):
            raise ValueError("Threshold cannot exceed number of parties")
        self.amount = amount
        self.currency = currency
        self.parties = {p.name: p for p in parties}
        self.threshold = threshold
        self.funded = False
        self._signatures: dict[str, bytes] = {}
        self._release_message = self._build_release_message()

    def _build_release_message(self) -> bytes:
        """
        The exact bytes every signer signs. Binding the amount and
        currency into the signed message prevents a captured signature
        from a past deal being replayed against a different escrow.
        """
        parties_str = ",".join(sorted(self.parties.keys()))
        return f"RELEASE|{self.amount}|{self.currency}|{parties_str}".encode("utf-8")

    def fund(self) -> None:
        """Client deposits funds into escrow. In reality this would be an
        on-chain multisig address or a held payment via a payment processor."""
        self.funded = True
        print(f"[escrow] Funded: {self.amount} {self.currency} held in escrow.")

    def submit_signature(self, party_name: str) -> None:
        """
        A party signs off on releasing the funds. We verify the signature
        immediately against that party's known public key — a signature
        that doesn't verify is rejected rather than silently counted.
        """
        if party_name not in self.parties:
            raise ValueError(f"Unknown party: {party_name}")
        party = self.parties[party_name]
        signature = party.sign(self._release_message)

        try:
            party.public_key.verify(signature, self._release_message)
        except InvalidSignature:
            raise RuntimeError(f"Signature from {party_name} failed verification")

        self._signatures[party_name] = signature
        print(f"[escrow] Valid signature received from {party_name} "
              f"({len(self._signatures)}/{self.threshold} needed).")

    def try_release(self) -> bool:
        """
        Release funds if we've reached the signature threshold.
        Returns True if released, False if still waiting on more signers.
        """
        if not self.funded:
            print("[escrow] Cannot release: escrow was never funded.")
            return False
        if len(self._signatures) < self.threshold:
            print(f"[escrow] Not enough signatures yet "
                  f"({len(self._signatures)}/{self.threshold}).")
            return False

        # Re-verify every collected signature before release — belt and
        # suspenders, in case signatures were collected out of order or
        # the message binding above had a bug.
        for name, sig in self._signatures.items():
            self.parties[name].public_key.verify(sig, self._release_message)

        print(f"[escrow] Threshold met: releasing {self.amount} {self.currency} "
              f"to the Freelancer.")
        return True


def demo() -> None:
    print("=== Multisig Escrow Demo: Freelance Payment ===\n")

    client = Party("Client")
    freelancer = Party("Freelancer")
    arbitrator = Party("Arbitrator")

    escrow = MultisigEscrow(
        amount=1500.00,
        currency="USD",
        parties=[client, freelancer, arbitrator],
        threshold=2,  # any 2 of the 3 must agree
    )

    escrow.fund()

    print("\n--- Scenario: work delivered, normal release ---")
    escrow.submit_signature("Client")
    escrow.submit_signature("Freelancer")
    escrow.try_release()

    print("\n--- Scenario: dispute, arbitrator sides with freelancer ---")
    escrow2 = MultisigEscrow(
        amount=800.00,
        currency="USD",
        parties=[client, freelancer, arbitrator],
        threshold=2,
    )
    escrow2.fund()
    escrow2.submit_signature("Freelancer")
    escrow2.try_release()  # only 1/2 so far
    escrow2.submit_signature("Arbitrator")
    escrow2.try_release()


if __name__ == "__main__":
    demo()
