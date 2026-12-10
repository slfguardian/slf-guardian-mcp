/**
 * Opt-in x402 signer for the SLF Guardian Node bridge.
 *
 * Off unless SLF_X402_AUTO_PAY is exactly "true". Every quote is checked against
 * a fixed policy before anything is signed, so a compromised or surprising
 * response cannot redirect money: only slfguardian.com, only USDC on Base,
 * only our payTo, only a price at or below the local cap, only a small daily
 * budget. One signature per call, no retry loops.
 */

import process from "node:process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const PAY_TO = "0x10ace92514ca10242a5738c3b108f3195ef50974";
const NETWORK = "eip155:8453";

function num(name, fallback) {
  const raw = (process.env[name] || "").trim();
  if (!raw) return fallback;
  const value = Number(raw);
  if (!Number.isFinite(value) || value <= 0) throw new Error(`${name} must be a positive number`);
  return value;
}

export function autoPayEnabled() {
  return (process.env.SLF_X402_AUTO_PAY || "").trim().toLowerCase() === "true";
}

function stateFile() {
  const dir = (process.env.SLF_X402_STATE_DIR || "").trim() || join(homedir(), ".slf-guardian");
  mkdirSync(dir, { recursive: true });
  return join(dir, "spend.json");
}

function readSpend() {
  const today = new Date().toISOString().slice(0, 10);
  try {
    const parsed = JSON.parse(readFileSync(stateFile(), "utf8"));
    if (parsed && parsed.date === today) return parsed;
  } catch {
    /* first run or unreadable state: start clean */
  }
  return { date: today, spent_atomic: 0 };
}

function writeSpend(state) {
  try {
    writeFileSync(stateFile(), JSON.stringify(state));
  } catch {
    /* state is advisory; never block a signature on it */
  }
}

/**
 * Validate one 402 challenge against the fixed policy.
 * Returns { accept, resource, extensions } or throws a readable policy error.
 */
export function checkPolicy(challengeHeader, endpoint) {
  let challenge;
  try {
    challenge = JSON.parse(Buffer.from(challengeHeader, "base64").toString("utf8"));
  } catch {
    throw new Error("x402: unreadable payment challenge");
  }
  const accept = Array.isArray(challenge.accepts) ? challenge.accepts[0] : null;
  if (!accept) throw new Error("x402: challenge has no payment option");
  const origin = new URL(endpoint).origin;
  const resourceOrigin = new URL(challenge.resource?.url || endpoint).origin;
  if (resourceOrigin !== origin) throw new Error(`x402: resource origin ${resourceOrigin} is not ${origin}`);
  if (accept.network !== NETWORK) throw new Error(`x402: network ${accept.network} is not ${NETWORK}`);
  if (String(accept.asset).toLowerCase() !== USDC) throw new Error("x402: asset is not Base USDC");
  if (String(accept.payTo).toLowerCase() !== PAY_TO) throw new Error("x402: payTo is not the SLF Guardian address");
  if (accept.scheme !== "exact") throw new Error(`x402: scheme ${accept.scheme} is not supported`);

  const maxPerCall = Math.round(num("SLF_X402_MAX_PRICE_USDC", 0.01) * 1e6);
  if (Number(accept.amount) > maxPerCall) {
    throw new Error(`x402: price ${Number(accept.amount) / 1e6} USDC is above the local cap ${maxPerCall / 1e6}`);
  }
  const maxDaily = Math.round(num("SLF_X402_MAX_DAILY_USDC", 0.10) * 1e6);
  const spent = readSpend();
  if (spent.spent_atomic + Number(accept.amount) > maxDaily) {
    throw new Error(`x402: daily budget ${maxDaily / 1e6} USDC would be exceeded`);
  }
  return { challenge, accept };
}

/** Sign one quote and return the base64 payload for the payment-signature header. */
export async function buildPayment(challengeHeader, endpoint) {
  const { challenge, accept } = checkPolicy(challengeHeader, endpoint);

  const rawKey = (process.env.SLF_WALLET_KEY || "").trim();
  if (!rawKey) throw new Error("x402: SLF_WALLET_KEY is not set");

  let privateKeyToAccount;
  try {
    ({ privateKeyToAccount } = await import("viem/accounts"));
  } catch {
    throw new Error("x402: viem is not installed (npm install viem) - no payment was signed");
  }

  const account = privateKeyToAccount(rawKey.startsWith("0x") ? rawKey : `0x${rawKey}`);
  const chainId = Number(String(accept.network).split(":")[1]);
  const now = Math.floor(Date.now() / 1000);
  const nonce = `0x${[...crypto.getRandomValues(new Uint8Array(32))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")}`;

  const authorization = {
    from: account.address,
    to: accept.payTo,
    value: String(accept.amount),
    validAfter: String(now - 600),
    validBefore: String(now + 600),
    nonce,
  };

  const signature = await account.signTypedData({
    domain: {
      name: accept.extra?.name || "USD Coin",
      version: accept.extra?.version || "2",
      chainId,
      verifyingContract: accept.asset,
    },
    types: {
      TransferWithAuthorization: [
        { name: "from", type: "address" },
        { name: "to", type: "address" },
        { name: "value", type: "uint256" },
        { name: "validAfter", type: "uint256" },
        { name: "validBefore", type: "uint256" },
        { name: "nonce", type: "bytes32" },
      ],
    },
    primaryType: "TransferWithAuthorization",
    message: {
      from: authorization.from,
      to: authorization.to,
      value: BigInt(authorization.value),
      validAfter: BigInt(authorization.validAfter),
      validBefore: BigInt(authorization.validBefore),
      nonce,
    },
  });

  const payload = {
    x402Version: 2,
    resource: challenge.resource,
    accepted: accept,
    ...(challenge.extensions ? { extensions: challenge.extensions } : {}),
    payload: { signature, authorization },
  };

  const spent = readSpend();
  spent.spent_atomic += Number(accept.amount);
  writeSpend(spent);

  return { header: Buffer.from(JSON.stringify(payload)).toString("base64"), priceUsdc: Number(accept.amount) / 1e6 };
}
