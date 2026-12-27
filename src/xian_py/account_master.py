"""Portable single-master backups. See ACCOUNT_MASTER_BACKUP.md in xian-meta."""

import copy
import hashlib
import json
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from nacl.signing import SigningKey
from xian_accounts.hybrid import AccountRecord, account_address, exact_dict, hex_bytes, uint64

from xian_py.hybrid import (
    AccountTransitionDraft,
    backup_fields,
    decrypt_backup,
    parse_policy_version,
)
from xian_py.transaction import canonical_json

_AAD = b"XIAN-ACCOUNT-MASTER-BACKUP\0v1"


def _material(chain, sender, epoch, seed, version):
    if type(chain) is not str or not 1 <= len(chain) <= 256 or type(sender) is not str:
        raise ValueError("invalid master identity")
    hex_bytes(sender, 32)
    uint64(epoch)
    root = hex_bytes(seed, 32)
    if version != 1 and epoch != 0:
        raise ValueError("a native account starts at epoch zero")
    # 1: for an address that existed before. 2: the address follows from the keys, for one
    # network. 3: the same on every network; new accounts use this.
    context = {1: [chain, sender, epoch], 2: [chain, "00" * 32, epoch], 3: [epoch]}[version]
    pairs = {}
    for role in ("active", "recovery"):

        def derive(algorithm):
            return HKDF(
                algorithm=hashes.SHA512(),
                length=32,
                salt=b"XIAN-ACCOUNT-MASTER\0v%d" % version,
                info=canonical_json([*context, role, algorithm]).encode(),
            ).derive(root)

        ed, pq = derive("ed25519"), derive("ml-dsa-65")
        pairs[role] = {
            "public": {
                "ed25519": bytes(SigningKey(ed).verify_key).hex(),
                "ml_dsa_65": MLDSA65PrivateKey.from_seed_bytes(pq)
                .public_key()
                .public_bytes_raw()
                .hex(),
            },
            "secret": {"ed25519_seed": ed.hex(), "ml_dsa_65": pq.hex()},
        }
    record = AccountRecord.from_dict(
        {
            "version": 1,
            "epoch": epoch,
            "active": pairs["active"]["public"],
            "recovery": pairs["recovery"]["public"],
        }
    ).to_dict()
    if version != 1:
        sender = account_address(AccountRecord.from_dict(record))
    return {
        role: {
            "version": 2,
            "kind": "xian-account-backup",
            "chain_id": chain,
            "sender": sender,
            "record": record,
            "role": role,
            "secret": pairs[role]["secret"],
        }
        for role in ("active", "recovery")
    }


def create_account_master(
    chain_id, sender=None, epoch=0, *, seed=None, policy_version=None, version=None
):
    """New keys, for the address ``sender`` or for one of their own.

    Who recomputes an address of its own from a bare ``seed`` has to state the ``version`` that
    made it: 2 before this release, 3 since. Backup files state it themselves.
    """
    if sender is None and version is None and seed is not None:
        raise ValueError("a seed without an address needs the version of its master")
    if version is None:
        version = 3 if sender is None else 1
    if version not in ((2, 3) if sender is None else (1,)):
        raise ValueError("unsupported master version")
    seed = secrets.token_hex(32) if seed is None else seed
    active = _material(chain_id, sender if sender is not None else "00" * 32, epoch, seed, version)[
        "active"
    ]
    return {
        "version": version,
        "kind": "xian-account-master",
        "chain_id": chain_id,
        "sender": active["sender"],
        "record": active["record"],
        "master_seed": seed,
        **(
            {"policy_version": parse_policy_version(policy_version)}
            if policy_version is not None
            else {}
        ),
    }


def validate_account_master(value):
    backup_fields(value, {"version", "kind", "chain_id", "sender", "record", "master_seed"})
    if (
        type(value["version"]) is not int
        or value["version"] not in (1, 2, 3)
        or value["kind"] != "xian-account-master"
    ):
        raise ValueError("unsupported master backup")
    record = AccountRecord.from_dict(value["record"])
    material = _material(
        value["chain_id"], value["sender"], record.epoch, value["master_seed"], value["version"]
    )
    if (
        material["active"]["record"] != value["record"]
        or material["active"]["sender"] != value["sender"]
    ):
        raise ValueError("master does not match account keys")
    return copy.deepcopy(value)


def account_backup_from_master(value, role):
    if role not in ("active", "recovery"):
        raise ValueError("invalid account role")
    master = validate_account_master(value)
    backup = _material(
        master["chain_id"],
        master["sender"],
        master["record"]["epoch"],
        master["master_seed"],
        master["version"],
    )[role]
    backup["policy_version"] = master.get("policy_version", min(master["version"], 2))
    return backup


def _require_master_password(password: str) -> None:
    if not isinstance(password, str) or len(password) < 12:
        raise ValueError("use a backup password of at least 12 characters")


def export_account_master(value, password: str):
    """Encrypt the master for offline storage."""
    _require_master_password(password)
    clear = canonical_json(validate_account_master(value))
    salt, iv = secrets.token_bytes(16), secrets.token_bytes(12)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000, 32)
    return json.dumps(
        {
            "version": 1,
            "kind": "xian-account-master-encrypted",
            "iterations": 600_000,
            "salt": salt.hex(),
            "iv": iv.hex(),
            "ciphertext": AESGCM(key).encrypt(iv, clear.encode(), _AAD).hex(),
        }
    )


def _read(text):
    if type(text) is not str or len(text) > 100_000:
        raise ValueError("account backup too large")
    value = json.loads(text)
    if type(value) is not dict:
        raise ValueError("invalid backup")
    return value


def import_account_master(text, password: str):
    return _decrypt_master(_read(text), password)


def _decrypt_master(value, password):
    _require_master_password(password)
    if value.get("kind") != "xian-account-master-encrypted":
        raise ValueError("expected an encrypted master backup")
    exact_dict(value, {"version", "kind", "iterations", "salt", "iv", "ciphertext"})
    if (
        type(value["version"]) is not int
        or value["version"] != 1
        or type(value["iterations"]) is not int
        or value["iterations"] != 600_000
        or type(value["ciphertext"]) is not str
        or not 32 <= len(value["ciphertext"]) <= 100_000
    ):
        raise ValueError("invalid encrypted master backup")
    salt, iv = hex_bytes(value["salt"], 16), hex_bytes(value["iv"], 12)
    ciphertext = hex_bytes(value["ciphertext"], len(value["ciphertext"]) // 2)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000, 32)
    return validate_account_master(_read(AESGCM(key).decrypt(iv, ciphertext, _AAD).decode()))


def read_account_credential(text, password, role):
    value = _read(text)
    backup = (
        decrypt_backup(text, password)
        if value.get("kind") == "xian-account-backup-encrypted"
        else account_backup_from_master(_decrypt_master(value, password), role)
    )
    if backup["role"] != role:
        raise ValueError("wrong backup role")
    return backup


class MasterAccountTransitionDraft(AccountTransitionDraft):
    """Recommended transition: reopen ONE saved master backup before signing."""

    def __init__(self, chain_id, sender: str, epoch, *, policy_version=None):
        if sender is None:
            raise ValueError("a new account needs no transition; use AccountWallet")
        self._master = create_account_master(chain_id, sender, epoch, policy_version=policy_version)
        self.active = account_backup_from_master(self._master, "active")
        self.recovery = account_backup_from_master(self._master, "recovery")
        self._verified = {}
        self._verified_master = None

    def export_master_backup(self, password: str):
        return export_account_master(self._master, password)

    def verify_master_backup(self, text, password: str):
        self._verified_master = None
        master = import_account_master(text, password)
        if (
            master != self._master
            or account_backup_from_master(master, "active") != self.active
            or account_backup_from_master(master, "recovery") != self.recovery
        ):
            raise ValueError("not the master backup for this draft")
        self._verified_master = self._fingerprint()

    def _fingerprint(self):
        return canonical_json([self._master, self.active, self.recovery])

    @property
    def ready(self):
        return self._verified_master == self._fingerprint()

    def sign(self, payload, authority=None):
        if not self.ready:
            raise ValueError("reopen and verify the new master backup first")
        return super().sign(payload, authority)


class SavedMasterDraft(MasterAccountTransitionDraft):
    """The draft of an encrypted master backup that was saved before, ready to sign."""

    def __init__(self, text, password: str):
        self._master = import_account_master(text, password)
        self.active = account_backup_from_master(self._master, "active")
        self.recovery = account_backup_from_master(self._master, "recovery")
        self._verified = {}
        self._verified_master = self._fingerprint()
