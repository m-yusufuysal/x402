"""
15-line Python LangChain / CrewAI / OpenAI Agents pre-sign security guard using `baseguard-x402`.
Install: pip install baseguard-x402
"""
import os
from baseguard_x402 import BaseGuardEnforcer, BaseGuardPolicyBlockedError

enforcer = BaseGuardEnforcer(
    api_key=os.environ.get("BASEGUARD_KEY"),  # $1 starter key: https://baseguard.xyz/credits
    max_usd_per_tx=500.0,
    max_usd_per_day=2000.0,
    allowed_chains=["base", "arbitrum", "polygon", "ethereum", "solana"],
)

def safe_execute_trade(chain: str, token_address: str, amount_usd: float, sign_fn):
    try:
        return enforcer.guard_action(
            {"actionType": "swap", "chain": chain, "target": token_address, "amountUsd": amount_usd},
            sign_fn,
        )
    except BaseGuardPolicyBlockedError as err:
        return {"blocked": True, "code": err.code, "reasons": err.reasons}
