"""Accounts of a recovery phrase, and the vectors that xian-js checks too.

``fixtures/account.json`` has the phrase, the seed, the public keys, the address and two first
transactions. xian-js keeps a byte-identical copy in packages/client/tests/fixtures/account.json.
Run this file as a script to write it again after an intended change.
"""

import asyncio
import copy
import hashlib
import hmac
import json
from base64 import b64decode, b64encode
from pathlib import Path
from unittest.mock import patch

import pytest

pytest.importorskip("pqcrypto")
pytest.importorskip("cryptography")
pytest.importorskip("mnemonic")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from xian_py import Wallet, XianAsync
from xian_py.account import AccountError, AccountWallet, account_to_show, phrase_master_seed
from xian_py.account_master import (
    MasterAccountTransitionDraft,
    account_backup_from_master,
    create_account_master,
    export_account_master,
    import_account_master,
    validate_account_master,
)
from xian_py.hybrid import HybridWallet
from xian_py.transaction import broadcast_tx_wait_async, decode_dict, prepare_transaction

FIXTURE = Path(__file__).parents[1] / "fixtures" / "account.json"
PHRASE = "legal winner thank year wave sausage worth useful legal winner thank yellow"
CHAIN = "strict-test"
PASSWORD = "correct horse battery staple"
STRICT = {"version": 2, "transition_chi": 1000}
PAY_RECORD = b"XMP1\x02" + bytes([90]) * 97236


def transfer(sender, nonce=0, **changes):
    call = dict(chain_id=CHAIN, sender=sender, nonce=nonce, chi_supplied=900)
    call.update(contract="currency", function="transfer", kwargs={"amount": 1, "to": "ab" * 32})
    return {**call, **changes}


def pay(sender):
    record = b64encode(PAY_RECORD).decode()
    return transfer(
        sender, contract="con_native_shielded_pool", function="pay", kwargs={"record": record}
    )


def vectors():
    accounts = []
    for index in (0, 1, 2**31 - 1):
        account = AccountWallet.from_mnemonic(PHRASE, index)
        accounts.append(
            {
                "index": index,
                "master_seed": account.master_seed,
                "record": account.public_record,
                "address": account.public_key,
            }
        )
    account = AccountWallet.from_mnemonic(PHRASE)
    openings = {}
    for name, payload in (("transfer", transfer), ("pay", pay)):
        signed = account.sign_transaction(payload(account.public_key))
        wire = prepare_transaction(signed)
        if name == "pay":
            signed["payload"]["kwargs"]["record"] = ""
        openings[name] = {
            "payload": signed["payload"],
            "signature": signed["metadata"]["auth"]["signature"],
            "wire_bytes": len(wire.submitted_bytes),
            "tx_hash": wire.tx_hash,
        }
    return {
        "description": "Accounts of one recovery phrase and their first transactions. The record "
        "of `pay` is left out: XMP1, the byte 02, then the byte 5a 97236 times, in base64.",
        "phrase": PHRASE,
        "accounts": accounts,
        "openings": openings,
    }


# --- an own computation, without the code under test ----------------------------


def hkdf(key, salt, info):
    return hmac.new(
        hmac.new(salt, key, hashlib.sha512).digest(), info + b"\1", hashlib.sha512
    ).digest()[:32]


def computed(phrase, index):
    bip39 = hashlib.pbkdf2_hmac("sha512", phrase.encode(), b"mnemonic", 2048)
    seed = hkdf(bip39, b"XIAN-ACCOUNT-MASTER-MNEMONIC\0v1", b"[%d]" % index)
    record, wire = {"version": 1, "epoch": 0}, b""
    for role in ("active", "recovery"):
        secret = {
            name: hkdf(seed, b"XIAN-ACCOUNT-MASTER\0v3", f'[0,"{role}","{name}"]'.encode())
            for name in ("ed25519", "ml-dsa-65")
        }
        keys = [
            Ed25519PrivateKey.from_private_bytes(secret["ed25519"]),
            MLDSA65PrivateKey.from_seed_bytes(secret["ml-dsa-65"]),
        ]
        ed, pq = (key.public_key().public_bytes_raw() for key in keys)
        record[role] = {"ed25519": ed.hex(), "ml_dsa_65": pq.hex()}
        wire += ed + pq
    address = hashlib.sha3_256(b"XIAN_ACCOUNT_ADDRESS_V1\0" + wire).hexdigest()
    return {"index": index, "master_seed": seed.hex(), "record": record, "address": address}, wire


def test_a_phrase_gives_the_accounts_that_the_rules_say():
    fixture = json.loads(FIXTURE.read_text())
    assert fixture["phrase"] == PHRASE
    for account in fixture["accounts"]:
        assert computed(PHRASE, account["index"])[0] == account
        wallet = AccountWallet.from_mnemonic(PHRASE, account["index"])
        assert wallet.master_seed == account["master_seed"]
        assert wallet.public_record == account["record"]
        assert wallet.public_key == account["address"]
        assert wallet.on_chain(CHAIN).public_key == wallet.on_chain("another").public_key


def test_the_fixture_has_the_exact_bytes_of_first_transactions():
    fixture = json.loads(FIXTURE.read_text())
    account, keys = computed(PHRASE, 0)
    for name, opening in fixture["openings"].items():
        payload = copy.deepcopy(opening["payload"])
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        if name == "pay":
            body = PAY_RECORD + body
            payload["kwargs"]["record"] = b64encode(PAY_RECORD).decode()
        raw = b"XIAN\x02" + bytes.fromhex(opening["signature"]) + keys + body
        assert len(raw) == opening["wire_bytes"]
        assert hashlib.sha256(raw).hexdigest().upper() == opening["tx_hash"]
        auth = {
            "scheme": "xian_account_opening_v1",
            "signature": opening["signature"],
            "record": account["record"],
        }
        signed = {"payload": payload, "metadata": {"tx_format": "xian_account_v2", "auth": auth}}
        prepared = prepare_transaction(signed)
        assert prepared.submitted_bytes == raw
        assert prepared.rpc_hex == raw.hex()
        assert prepare_transaction(prepared.json_bytes) == prepared
        assert decode_dict(b64encode(raw).decode()) == signed


def test_a_payment_is_posted_as_binary_and_a_transfer_as_json():
    account = AccountWallet.from_mnemonic(PHRASE)
    for payload, binary in ((transfer, False), (pay, True)):
        prepared = prepare_transaction(account.sign_transaction(payload(account.public_key)))
        with patch("xian_py.transaction.request_json_async", return_value={}) as rpc:
            asyncio.run(broadcast_tx_wait_async("http://node", prepared))
        request = rpc.await_args.kwargs["request_kwargs"]
        assert request.get("data") == (prepared.submitted_bytes if binary else None)


def test_other_shapes_of_a_first_transaction_are_refused():
    account = AccountWallet.from_mnemonic(PHRASE)
    signed = account.sign_transaction(transfer(account.public_key))
    raw = prepare_transaction(signed).submitted_bytes

    def flip(at):
        return raw[:at] + bytes([raw[at] ^ 1]) + raw[at + 1 :]

    # the frame, its epoch, a key (the address no longer fits), a cut, extra bytes, no keys
    without = raw[: 5 + 3401] + raw[5 + 3401 + 3968 :]
    for bad in (flip(5), flip(5 + 27), flip(5 + 3401 + 40), raw[:5000], raw + b" ", without):
        with pytest.raises(ValueError):
            decode_dict(b64encode(bad).decode())
    with pytest.raises(ValueError):
        decode_dict(b64encode(raw).decode(), vm_profile="xian_vm_v1")
    auth = signed["metadata"]["auth"]
    other = AccountWallet.generate().public_record
    for bad in (
        {key: value for key, value in auth.items() if key != "record"},
        {**auth, "scheme": "ed25519_ml_dsa_65_v1"},
        {**auth, "record": other},
        {**auth, "record": {**auth["record"], "epoch": 1}},
    ):
        with pytest.raises(ValueError):
            prepare_transaction({**signed, "metadata": {**signed["metadata"], "auth": bad}})


@pytest.mark.parametrize("index", [-1, 2**31, 1.0, True, "0", None])
def test_only_real_account_numbers(index):
    with pytest.raises(ValueError, match="account_index"):
        AccountWallet.from_mnemonic(PHRASE, index)


def test_phrase_is_read_as_people_type_it():
    typed = "  " + PHRASE.upper().replace(" ", "\n ") + " "
    assert (
        AccountWallet.from_mnemonic(typed).public_key
        == AccountWallet.from_mnemonic(PHRASE).public_key
    )
    with pytest.raises(ValueError, match="mnemonic"):
        AccountWallet.from_mnemonic(PHRASE.replace("yellow", "winner"))
    with pytest.raises(ValueError, match="64 bytes"):
        phrase_master_seed(bytes(32), 0)


def test_masters_of_all_versions():
    account = AccountWallet.from_mnemonic(PHRASE)
    master = account.master(CHAIN)
    assert (master["version"], master["sender"]) == (3, account.public_key)
    assert import_account_master(export_account_master(master, PASSWORD), PASSWORD) == master
    assert account_backup_from_master(master, "active")["policy_version"] == 2
    unmarked = {key: value for key, value in master.items() if key != "policy_version"}
    assert account_backup_from_master(unmarked, "active")["policy_version"] == 2
    assert create_account_master(CHAIN)["version"] == 3
    # An address made before: only with its version.
    old = create_account_master("local-test", seed="01" * 32, version=2)
    assert old["sender"] == "c07bc54f6357ec4f87da53a52688b53d5931cae329d9ebd5f4d7015088df8f9d"
    with pytest.raises(ValueError, match="version"):
        create_account_master("local-test", seed="01" * 32)
    for arguments in (
        {"version": 1},
        {"version": 4},
        {"sender": "ab" * 32, "version": 3},
        {"epoch": 1},
    ):
        with pytest.raises(ValueError):
            create_account_master(CHAIN, **arguments)
    for broken in ({"version": 2}, {"version": 4}, {"sender": "ff" * 32}):
        with pytest.raises(ValueError):
            validate_account_master({**master, **broken})


# --- which form is due ----------------------------------------------------------


class Network:
    """The account state of a node. It counts what it is asked."""

    def __init__(self, policy=STRICT, record=None, listed=()):
        self.policy, self.record, self.listed, self.asked = policy, record, listed, []

    async def get_state(self, contract, variable, *keys):
        assert contract == "_accounts"
        self.asked.append(variable)
        if variable == "legacy":
            return True if keys[0] in self.listed else None
        return self.policy if variable == "policy" else self.record


def scheme(wallet, network, chain=CHAIN):
    signer = asyncio.run(wallet.for_network(chain, network.get_state))
    signed = signer.sign_transaction(transfer(wallet.public_key, chain_id=chain))
    return signed["metadata"]["auth"]["scheme"]


OPENING, KNOWN = "xian_account_opening_v1", "ed25519_ml_dsa_65_v1"


def test_the_keys_go_along_until_the_network_has_them():
    account, network = AccountWallet.from_mnemonic(PHRASE), Network()
    assert [scheme(account, network), scheme(account, network)] == [OPENING, OPENING]
    network.record, network.asked = account.public_record, []
    assert [scheme(account, network), scheme(account, network)] == [KNOWN, KNOWN]
    assert network.asked == ["records"]
    # Another network knows nothing of it.
    assert scheme(account, Network(), "another") == OPENING


def test_replaced_keys_are_refused_with_a_reason():
    account = AccountWallet.from_mnemonic(PHRASE)
    after = create_account_master(CHAIN, account.public_key, 1, policy_version=2)
    with pytest.raises(AccountError, match="backup file") as refused:
        scheme(account, Network(record=after["record"]))
    assert refused.value.code == "keys_replaced"
    # The new backup opens it.
    wallet = HybridWallet(account_backup_from_master(after, "active"))
    assert scheme(wallet, Network(record=after["record"])) == KNOWN


@pytest.mark.parametrize("policy", [None, {**STRICT, "version": 1, "enrollment_open": True}])
def test_nothing_is_signed_for_a_network_without_such_accounts(policy):
    with pytest.raises(AccountError) as refused:
        scheme(AccountWallet.from_mnemonic(PHRASE), Network(policy))
    assert refused.value.code == "not_here"


def test_a_saved_backup_of_an_account_that_never_sent_works():
    old = account_backup_from_master(
        create_account_master(CHAIN, seed="02" * 32, version=2), "active"
    )
    assert scheme(HybridWallet(old), Network()) == OPENING
    assert scheme(HybridWallet(old), Network(record=old["record"])) == KNOWN
    unmarked = {key: value for key, value in old.items() if key != "policy_version"}
    wallet, network = HybridWallet(unmarked), Network()
    assert scheme(wallet, network) == OPENING
    assert network.asked[:2] == ["policy", "records"]
    network.record, network.asked = old["record"], []
    assert scheme(HybridWallet(unmarked), network) == KNOWN
    assert network.asked == ["policy", "records"]
    # Keys for an address that existed before never prove themselves.
    enrolled = create_account_master(CHAIN, "cd" * 32, policy_version=2)
    assert not HybridWallet(account_backup_from_master(enrolled, "active")).opens


def test_permits_need_a_first_transaction():
    account = AccountWallet.from_mnemonic(PHRASE)
    terms = dict(spender="con_dex", amount="1", deadline="2099-01-01 00:00:00", nonce=0)
    signer = asyncio.run(account.for_network(CHAIN, Network().get_state))
    with pytest.raises(AccountError) as refused:
        signer.sign_permit(**terms)
    assert refused.value.code == "first_transaction_needed"
    network = Network(record=account.public_record)
    assert asyncio.run(account.for_network(CHAIN, network.get_state)).sign_permit(**terms)
    with pytest.raises(ValueError):
        account.sign_msg("anything")


def test_the_phrase_authorizes_new_keys():
    account = AccountWallet.from_mnemonic(PHRASE)
    draft = MasterAccountTransitionDraft(CHAIN, account.public_key, 1, policy_version=2)
    draft.verify_master_backup(draft.export_master_backup(PASSWORD), PASSWORD)
    call = transfer(account.public_key, 1, contract="_accounts", function="rotate")
    call["kwargs"] = {"record": draft.active["record"]}
    recovery = account_backup_from_master(account.master(CHAIN), "recovery")
    assert draft.sign(call, recovery)["metadata"]["auth"]["scheme"] == KNOWN
    with pytest.raises(ValueError, match="AccountWallet"):
        MasterAccountTransitionDraft(CHAIN, None, 0)


def test_which_address_is_of_use():
    old, new = Wallet("23" * 32).public_key, AccountWallet.from_mnemonic(PHRASE).public_key

    def shown(network, new=new):
        return asyncio.run(account_to_show(network, old, new))

    assert shown(Network()) == new
    assert shown(Network(), None) is None
    assert shown(Network(listed=[old])) == old
    assert shown(Network(record=create_account_master(CHAIN, old)["record"])) == old
    assert shown(Network(policy=None)) == old
    assert shown(Network(policy={**STRICT, "version": 1, "enrollment_open": True})) == old


# --- through the client ---------------------------------------------------------


class Node(Network):
    """A node behind the SDK's HTTP layer. A block takes what arrived."""

    def __init__(self):
        super().__init__()
        self.sent, self.lose_answer = [], False

    async def rpc(self, method, url, **options):
        raw = b64decode(options["request_kwargs"]["json"]["params"]["tx"])
        signed = decode_dict(b64encode(raw).decode())
        self.sent.append((signed["payload"]["nonce"], signed["metadata"]["auth"]["scheme"]))
        if self.lose_answer:
            raise ConnectionError("the answer is lost")
        return {
            "result": {"code": 0, "hash": hashlib.sha256(raw).hexdigest().upper()},
        }

    def run(self, account, *actions):
        async def go():
            async with XianAsync("http://node", chain_id=CHAIN, wallet=account) as client:

                async def nonce():
                    return 0

                with (
                    patch.object(client, "get_state", self.get_state),
                    patch.object(client, "_read_network_nonce", nonce),
                    patch("xian_py.transaction.request_json_async", self.rpc),
                ):
                    for action in actions:
                        if action == "block":
                            self.record = account.public_record
                        else:
                            await client.send_tx("currency", "transfer", {"amount": 1}, chi=900)

        asyncio.run(go())


def test_two_sends_before_the_first_block_and_one_after():
    node = Node()
    node.run(AccountWallet.from_mnemonic(PHRASE), "send", "send", "block", "send")
    assert node.sent == [(0, OPENING), (1, OPENING), (2, KNOWN)]


def test_a_lost_answer_and_a_restart_change_nothing():
    node = Node()
    node.lose_answer = True
    with pytest.raises(Exception, match="lost"):
        node.run(AccountWallet.from_mnemonic(PHRASE), "send")
    node.lose_answer = False
    # The transaction had arrived or not: a new process asks the network.
    node.run(AccountWallet.from_mnemonic(PHRASE), "send", "block", "send")
    assert [form for _, form in node.sent][-2:] == [OPENING, KNOWN]


if __name__ == "__main__":
    FIXTURE.write_text(json.dumps(vectors(), indent=2) + "\n")
