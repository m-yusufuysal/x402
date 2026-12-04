import { createHash } from "node:crypto";
import express from "express";
import type { Server } from "node:http";
import type { Address, Hex } from "viem";
import { getAddress, verifyTypedData } from "viem";
import { BASE_NETWORKS, type SupportedBaseNetwork } from "./config.js";

const TRANSFER_WITH_AUTHORIZATION_TYPES = {
  TransferWithAuthorization: [
    { name: "from", type: "address" },
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "validAfter", type: "uint256" },
    { name: "validBefore", type: "uint256" },
    { name: "nonce", type: "bytes32" },
  ],
} as const;

interface ExactEvmPaymentPayload {
  x402Version: number;
  scheme: string;
  network: SupportedBaseNetwork;
  payload: {
    signature: Hex;
    authorization: {
      from: Address;
      to: Address;
      value: string;
      validAfter: string;
      validBefore: string;
      nonce: Hex;
    };
  };
}

interface PaymentRequirementsBody {
  scheme: string;
  network: SupportedBaseNetwork;
  maxAmountRequired: string;
  payTo: Address;
  asset: Address;
  extra?: {
    name?: string;
    version?: string;
  };
}

/**
 * Cryptographic local x402 Facilitator for deterministic local & CI E2E tests.
 * Verifies real EIP-712 / EIP-3009 USDC TransferWithAuthorization signatures using viem's
 * verifyTypedData without broadcasting to an external RPC or requiring funded testnet USDC.
 */
export async function startLocalFacilitator(): Promise<{
  url: `${string}://${string}`;
  server: Server;
  close: () => Promise<void>;
}> {
  const app = express();
  app.use(express.json());

  const usedNonces = new Set<string>();

  async function validateAuthorization(
    paymentPayload: ExactEvmPaymentPayload,
    paymentRequirements: PaymentRequirementsBody
  ): Promise<{ isValid: boolean; invalidReason?: string; payer?: string }> {
    if (!paymentPayload?.payload?.authorization || !paymentPayload?.payload?.signature) {
      return { isValid: false, invalidReason: "invalid_payload" };
    }

    const { authorization, signature } = paymentPayload.payload;
    const networkMeta = BASE_NETWORKS[paymentRequirements.network];
    if (!networkMeta) {
      return { isValid: false, invalidReason: "unsupported_network" };
    }

    if (paymentPayload.network !== paymentRequirements.network) {
      return { isValid: false, invalidReason: "network_mismatch" };
    }

    if (getAddress(authorization.to) !== getAddress(paymentRequirements.payTo)) {
      return { isValid: false, invalidReason: "recipient_mismatch" };
    }

    if (BigInt(authorization.value) < BigInt(paymentRequirements.maxAmountRequired)) {
      return { isValid: false, invalidReason: "insufficient_amount" };
    }

    const nowSec = BigInt(Math.floor(Date.now() / 1000));
    if (BigInt(authorization.validBefore) <= nowSec) {
      return { isValid: false, invalidReason: "authorization_expired" };
    }
    if (BigInt(authorization.validAfter) > nowSec) {
      return { isValid: false, invalidReason: "authorization_not_yet_valid" };
    }

    const nonceKey = `${authorization.from.toLowerCase()}:${authorization.nonce.toLowerCase()}`;
    if (usedNonces.has(nonceKey)) {
      return { isValid: false, invalidReason: "nonce_already_used" };
    }

    const domain = {
      name: paymentRequirements.extra?.name || networkMeta.usdcEip712Name,
      version: paymentRequirements.extra?.version || networkMeta.usdcEip712Version,
      chainId: networkMeta.chainId,
      verifyingContract: getAddress(paymentRequirements.asset),
    };

    const sigValid = await verifyTypedData({
      address: getAddress(authorization.from),
      domain,
      types: TRANSFER_WITH_AUTHORIZATION_TYPES,
      primaryType: "TransferWithAuthorization",
      message: {
        from: getAddress(authorization.from),
        to: getAddress(authorization.to),
        value: BigInt(authorization.value),
        validAfter: BigInt(authorization.validAfter),
        validBefore: BigInt(authorization.validBefore),
        nonce: authorization.nonce,
      },
      signature,
    });

    if (!sigValid) {
      return { isValid: false, invalidReason: "invalid_exact_evm_payload_signature" };
    }

    return { isValid: true, payer: getAddress(authorization.from) };
  }

  app.get("/supported", (_req, res) => {
    res.json({
      kinds: [
        { x402Version: 1, scheme: "exact", network: "base-sepolia" },
        { x402Version: 1, scheme: "exact", network: "base" },
      ],
    });
  });

  app.post("/verify", async (req, res) => {
    try {
      const { paymentPayload, paymentRequirements } = req.body as {
        paymentPayload: ExactEvmPaymentPayload;
        paymentRequirements: PaymentRequirementsBody;
      };
      const result = await validateAuthorization(paymentPayload, paymentRequirements);
      res.status(200).json(result);
    } catch {
      res.status(200).json({ isValid: false, invalidReason: "unexpected_verify_error" });
    }
  });

  app.post("/settle", async (req, res) => {
    try {
      const { paymentPayload, paymentRequirements } = req.body as {
        paymentPayload: ExactEvmPaymentPayload;
        paymentRequirements: PaymentRequirementsBody;
      };
      const check = await validateAuthorization(paymentPayload, paymentRequirements);
      if (!check.isValid) {
        res.status(200).json({
          success: false,
          errorReason: check.invalidReason || "invalid_payment",
          transaction: "",
          network: paymentRequirements.network,
          payer: check.payer,
        });
        return;
      }

      const auth = paymentPayload.payload.authorization;
      const nonceKey = `${auth.from.toLowerCase()}:${auth.nonce.toLowerCase()}`;
      usedNonces.add(nonceKey);

      const deterministicTxHash = `0x${createHash("sha256")
        .update(`${auth.from}:${auth.to}:${auth.value}:${auth.nonce}`)
        .digest("hex")}`;

      res.status(200).json({
        success: true,
        transaction: deterministicTxHash,
        network: paymentRequirements.network,
        payer: check.payer,
      });
    } catch {
      res.status(200).json({
        success: false,
        errorReason: "unexpected_settle_error",
        transaction: "",
        network: "base-sepolia",
      });
    }
  });

  const server = await new Promise<Server>((resolve) => {
    const srv = app.listen(0, "127.0.0.1", () => resolve(srv));
  });

  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  const url = `http://127.0.0.1:${port}` as `${string}://${string}`;

  return {
    url,
    server,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
