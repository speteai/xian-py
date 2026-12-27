from __future__ import annotations

import asyncio

from examples.x402_exact.common import (
    chain_id,
    contract_name,
    paid_resource_url,
    pay_to,
    payment_amount,
    require_wallet,
    token_contract,
    xian_client,
)
from xian_py import supports_x402_token, x402_request


async def main() -> None:
    wallet = require_wallet()
    asset = token_contract()
    settlement = contract_name()
    async with xian_client(wallet) as client:
        if not hasattr(wallet, "sign_permit"):
            raise ValueError("XIAN_ACTIVE_BACKUP is required.")
        # An account that never sent anything is refused: nobody could check its signature.
        wallet = await wallet.for_network(chain_id(), client.get_state)
        if not await supports_x402_token(client, asset=asset, settlement_contract=settlement):
            raise ValueError("Payment requires an XSC-002 token with delegated transfers.")
        nonce = await client.get_state(asset, "permit_nonces", wallet.public_key)
    response = await x402_request(
        "GET",
        paid_resource_url(),
        wallet=wallet,
        permit_nonce=nonce or 0,
        pay_to=pay_to(),
        # Only an option within these buyer-side terms is ever signed.
        chain_id=chain_id(),
        asset=asset,
        settlement_contract=settlement,
        max_amount=payment_amount(),
    )
    print(f"status={response.status}")
    if response.payment_payload is not None:
        print(f"payment_id={response.payment_payload.payment_id}")
    if response.payment_response is not None:
        print(f"payment_response={response.payment_response}")
    print(response.text)


if __name__ == "__main__":
    asyncio.run(main())
