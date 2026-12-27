"""Per-chain/account coordination for automatic transaction submission."""

import asyncio
from dataclasses import dataclass

from xian_py.exception import NonceReservationError


@dataclass
class Reservation:
    nonce: int | None = None
    tx_hash: str | None = None
    broadcast_started: bool = False


class NonceState:
    def __init__(self):
        self.send_lock = asyncio.Lock()
        self.lock = asyncio.Lock()
        self.next_nonce: int | None = None
        self.uncertain: Reservation | None = None

    async def reserve(self, read_nonce, *, refresh=False):
        async with self.lock:
            # Another program with the same account may have sent something since the last one here.
            network_nonce = await read_nonce()
            if self.uncertain is not None and network_nonce <= self.uncertain.nonce:
                raise NonceReservationError(
                    "Previous submission is unresolved; reconcile its transaction hash before sending again",
                    details={"nonce": self.uncertain.nonce, "tx_hash": self.uncertain.tx_hash},
                )
            self.uncertain = None
            # The network may not count the last transactions yet.
            nonce = max(network_nonce, self.next_nonce or 0)
            self.next_nonce = nonce if refresh else nonce + 1
            return nonce

    def release(self, reservation):
        # Automatic send_lock remains held through this transition.
        self.next_nonce = reservation.nonce

    def quarantine(self, reservation):
        self.uncertain = reservation
        self.next_nonce = None
