#!/usr/bin/env bash
set -euo pipefail

# Deploys BaseGuardPublicArbExecutor to Base Mainnet (Chain ID 8453)
# - Fee Recipient (Immutable): 0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5 (Cold Wallet)
# - Morpho Blue (0% Flashloan): 0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb
# - Protocol Fee: 1500 bps (15% of realized atomic profit; 85% to calling agent; 0% if reverted)
#
# Usage:
#   DEPLOYER_PRIVATE_KEY=0x... ./scripts/deploy-arb-executor.sh

if [ -z "${DEPLOYER_PRIVATE_KEY:-}" ]; then
  echo "Error: Set DEPLOYER_PRIVATE_KEY=0x... (wallet needs ~0.00015 ETH on Base Mainnet)"
  exit 1
fi

FEE_RECIPIENT="${FEE_RECIPIENT:-0xaE4B6B1CbDAe767D27d2C5D906FF578f60b584D5}"
MORPHO_BASE="${MORPHO_BASE:-0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb}"
PROTOCOL_FEE_BPS="${PROTOCOL_FEE_BPS:-1500}"
BASE_RPC_URL="${BASE_RPC_URL:-https://mainnet.base.org}"
FORGE_BIN="${FORGE_BIN:-$HOME/.foundry/bin/forge}"

echo "Deploying BaseGuardPublicArbExecutor to Base Mainnet..."
echo "  Fee Recipient: $FEE_RECIPIENT"
echo "  Morpho Blue:   $MORPHO_BASE"
echo "  Fee BPS:       $PROTOCOL_FEE_BPS (15%)"

"$FORGE_BIN" create \
  --root "$(cd "$(dirname "$0")/.." && pwd)" \
  --contracts contracts \
  --rpc-url "$BASE_RPC_URL" \
  --private-key "$DEPLOYER_PRIVATE_KEY" \
  --evm-version cancun \
  --via-ir \
  --optimize \
  --broadcast \
  contracts/BaseGuardPublicArbExecutor.sol:BaseGuardPublicArbExecutor \
  --constructor-args "$FEE_RECIPIENT" "$MORPHO_BASE" "$PROTOCOL_FEE_BPS"
