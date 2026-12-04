"""
BaseGuard Token Risk Oracle — Python x402 Client (LangGraph / CrewAI / AutoGen / Sniper Bots)

Allows any Python AI agent to autonomously discover, sign EIP-3009 USDC micro-payments on Base,
and consume BaseGuard's $0.01 standard audit, $0.05 deep honeypot audit, or $0.08 batch audit
(up to 10 tokens in parallel) with zero API keys.

Requirements:
    pip install httpx eth-account

Usage:
    from integrations.python_x402_client import BaseGuardX402Client

    client = BaseGuardX402Client(
        base_url="https://baseguard-api-production.up.railway.app",
        private_key="0xYOUR_AGENT_WALLET_PRIVATE_KEY",
        network="base",
    )
    audit = client.deep_honeypot_audit("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")
    print(audit["risk"]["verdict"], audit["risk"]["score"])
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import time
from typing import Any, Literal

import httpx
from eth_account import Account
from eth_account.messages import encode_typed_data

BASE_CHAIN_IDS = {
    "base": 8453,
    "base-sepolia": 84532,
}


class BaseGuardX402Client:
    """Autonomous x402 (HTTP 402 + EIP-3009 USDC on Base) client for BaseGuard Oracle."""

    def __init__(
        self,
        base_url: str = "https://baseguard-api-production.up.railway.app",
        private_key: str | None = None,
        network: Literal["base", "base-sepolia"] = "base",
        timeout_seconds: float = 15.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.private_key = private_key or os.environ.get("BUYER_PRIVATE_KEY")
        self.network = network
        self.timeout = timeout_seconds
        self.account = Account.from_key(self.private_key) if self.private_key else None

    def get_health(self) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as http:
            res = http.get(f"{self.base_url}/api/v1/health")
            res.raise_for_status()
            return res.json()

    def get_recent_feed(self) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as http:
            res = http.get(f"{self.base_url}/feed/recent")
            res.raise_for_status()
            return res.json()

    def preview_token(self, address: str) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as http:
            res = http.get(f"{self.base_url}/api/v1/preview", params={"address": address})
            res.raise_for_status()
            return res.json()

    def audit_token_risk(self, address: str, chain: str | None = None) -> dict[str, Any]:
        """Standard $0.01 USDC bytecode + EIP-1967 proxy implementation audit."""
        payload: dict[str, Any] = {"address": address, "includeBytecodeMetrics": True}
        if chain:
            payload["chain"] = chain
        return self._post_with_x402("/api/v1/token-risk-audit", payload)

    def deep_honeypot_audit(self, address: str, chain: str | None = None) -> dict[str, Any]:
        """Deep $0.05 USDC honeypot eth_call simulation + Uniswap/Aerodrome liquidity audit."""
        payload: dict[str, Any] = {"address": address, "includeBytecodeMetrics": True}
        if chain:
            payload["chain"] = chain
        return self._post_with_x402("/api/v1/deep-honeypot-audit", payload)

    def batch_audit(self, addresses: list[str], chain: str | None = None) -> dict[str, Any]:
        """High-throughput $0.08 USDC parallel batch audit for up to 10 Base tokens."""
        payload: dict[str, Any] = {"addresses": addresses[:10], "includeBytecodeMetrics": True}
        if chain:
            payload["chain"] = chain
        return self._post_with_x402("/api/v1/batch-risk-audit", payload)

    def _sign_x402_payment(self, accept: dict[str, Any]) -> str:
        if not self.account:
            raise RuntimeError(
                "BUYER_PRIVATE_KEY is required to sign x402 USDC payments automatically."
            )

        network = accept["network"]
        chain_id = BASE_CHAIN_IDS.get(network, 8453)
        now = int(time.time())
        valid_after = str(now - 60)
        valid_before = str(now + int(accept.get("maxTimeoutSeconds", 60)))
        nonce_hex = "0x" + secrets.token_hex(32)
        extra = accept.get("extra") or {}

        authorization = {
            "from": self.account.address,
            "to": accept["payTo"],
            "value": str(accept["maxAmountRequired"]),
            "validAfter": valid_after,
            "validBefore": valid_before,
            "nonce": nonce_hex,
        }

        typed_data = {
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"},
                ],
                "TransferWithAuthorization": [
                    {"name": "from", "type": "address"},
                    {"name": "to", "type": "address"},
                    {"name": "value", "type": "uint256"},
                    {"name": "validAfter", "type": "uint256"},
                    {"name": "validBefore", "type": "uint256"},
                    {"name": "nonce", "type": "bytes32"},
                ],
            },
            "primaryType": "TransferWithAuthorization",
            "domain": {
                "name": extra.get("name", "USD Coin"),
                "version": extra.get("version", "2"),
                "chainId": chain_id,
                "verifyingContract": accept["asset"],
            },
            "message": {
                "from": authorization["from"],
                "to": authorization["to"],
                "value": int(authorization["value"]),
                "validAfter": int(authorization["validAfter"]),
                "validBefore": int(authorization["validBefore"]),
                "nonce": bytes.fromhex(nonce_hex[2:]),
            },
        }

        signed = self.account.sign_message(encode_typed_data(full_message=typed_data))
        x_payment_payload = {
            "x402Version": 1,
            "scheme": accept.get("scheme", "exact"),
            "network": network,
            "payload": {
                "signature": "0x" + signed.signature.hex(),
                "authorization": authorization,
            },
        }
        return base64.b64encode(json.dumps(x_payment_payload).encode("utf-8")).decode("utf-8")

    def _post_with_x402(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        with httpx.Client(timeout=self.timeout) as http:
            # 1. Probe to receive HTTP 402 payment requirements
            first = http.post(url, json=body)
            if first.status_code == 200:
                return first.json()
            if first.status_code != 402:
                first.raise_for_status()

            challenge = first.json()
            accepts = challenge.get("accepts") or []
            if not accepts:
                raise RuntimeError(f"Malformed 402 challenge from {url}: {challenge}")

            # 2. Sign EIP-3009 USDC authorization and retry with X-PAYMENT header
            x_payment_b64 = self._sign_x402_payment(accepts[0])
            paid = http.post(url, json=body, headers={"X-PAYMENT": x_payment_b64})
            paid.raise_for_status()
            return paid.json()


# LangGraph / CrewAI tool wrapper helper
def create_langgraph_baseguard_tool(private_key: str | None = None):
    """Returns a callable function ready for LangGraph/CrewAI @tool registration."""
    client = BaseGuardX402Client(private_key=private_key)

    def check_base_token_safety(address: str, deep: bool = True) -> dict[str, Any]:
        """Audit a Base ERC-20 token for honeypots, proxy risks, and liquidity via x402 USDC."""
        return client.deep_honeypot_audit(address) if deep else client.audit_token_risk(address)

    return check_base_token_safety
