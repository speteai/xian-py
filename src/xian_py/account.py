"""Accounts that exist as soon as their keys do: free, offline, on every strict network.

``AccountWallet.from_mnemonic(phrase)`` gives the address at once. It can receive, and it simply
sends through ``Xian`` or ``XianAsync``: the first transactions carry the public keys, which
the network then keeps, and the wallet finds out by itself which form is due.

Install ``xian-tech-py[hybrid,hd]``.
"""

import copy
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from xian_py.account_master import account_backup_from_master, create_account_master
from xian_py.config import DEFAULT_VM_PROFILE
from xian_py.exception import AccountError as AccountError
from xian_py.hybrid import HybridWallet, committed_policy_version
from xian_py.transaction import canonical_json
from xian_py.upgrade import _is_listed
from xian_py.wallet import _load_mnemonic_library, _normalize_bip39_mnemonic

_MAX_ACCOUNT = 2**31 - 1
_MNEMONIC_SALT = b"XIAN-ACCOUNT-MASTER-MNEMONIC\0v1"


def phrase_master_seed(bip39_seed: bytes, account_index: int) -> str:
    """The master seed of one account of a recovery phrase, from the 64 bytes of its BIP39 seed
    without a passphrase."""
    if type(bip39_seed) is not bytes or len(bip39_seed) != 64:
        raise ValueError("expected the 64 bytes of a BIP39 seed")
    if type(account_index) is not int or not 0 <= account_index <= _MAX_ACCOUNT:
        raise ValueError(f"account_index must be an integer between 0 and {_MAX_ACCOUNT}")
    info = canonical_json([account_index]).encode()
    return (
        HKDF(algorithm=hashes.SHA512(), length=32, salt=_MNEMONIC_SALT, info=info)
        .derive(bip39_seed)
        .hex()
    )


class AccountWallet:
    """One account on all strict networks."""

    def __init__(self, master_seed: str):
        """``master_seed``: 32 bytes as hex. It is all there is to know, so keep it secret."""
        self._master_seed = master_seed
        # The keys don't depend on the network, so the name stands for any of them.
        master = create_account_master("any", seed=master_seed, policy_version=2, version=3)
        self._active = account_backup_from_master(master, "active")
        self._signers: dict[str, HybridWallet] = {}

    @classmethod
    def from_mnemonic(cls, mnemonic: str, account_index: int = 0) -> "AccountWallet":
        """Account number ``account_index`` of a recovery phrase of 12 to 24 words."""
        words = _normalize_bip39_mnemonic(mnemonic)
        seed = bytes(_load_mnemonic_library().to_seed(words))
        return cls(phrase_master_seed(seed, account_index))

    @classmethod
    def generate(cls) -> "AccountWallet":
        """An account without a phrase. Keep its master seed, or a file made from ``master``."""
        return cls(secrets.token_hex(32))

    @property
    def public_key(self) -> str:
        """The address."""
        return self._active["sender"]

    @property
    def master_seed(self) -> str:
        return self._master_seed

    @property
    def public_record(self) -> dict:
        """The public keys as the network stores them."""
        return copy.deepcopy(self._active["record"])

    def master(self, chain_id: str) -> dict:
        """The master backup for one network, for a file or as the authority to replace the keys."""
        return create_account_master(chain_id, seed=self._master_seed, policy_version=2, version=3)

    def on_chain(self, chain_id: str) -> HybridWallet:
        """The signer of this account on one network, also for permits and approvals."""
        if chain_id not in self._signers:
            self._signers[chain_id] = HybridWallet({**self._active, "chain_id": chain_id})
        return self._signers[chain_id]

    async def for_network(self, chain_id: str, get_state) -> HybridWallet:
        return await self.on_chain(chain_id).for_network(chain_id, get_state)

    def sign_transaction(self, payload: dict, *, vm_profile: str = DEFAULT_VM_PROFILE) -> dict:
        """Sign offline. It carries the keys, which a strict network accepts as long as they
        were never replaced."""
        return self.on_chain(payload["chain_id"]).sign_transaction(payload, vm_profile=vm_profile)

    def sign_msg(self, _message):
        raise ValueError("this kind of account can't sign messages")


async def account_to_show(client, old_address: str, new_address: str | None) -> str | None:
    """Which address of a recovery phrase or key is of use on this network.

    ``new_address`` is None for a key without a phrase. None is returned if the network can't use
    the old address and there is no new one: add a new account.
    """
    policy = await client.get_state("_accounts", "policy")
    if (
        policy is None
        or committed_policy_version(policy) != 2
        or await _is_listed(client, old_address)
        or await client.get_state("_accounts", "records", old_address) is not None
    ):
        return old_address
    return new_address
