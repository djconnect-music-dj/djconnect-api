import { describe, expect, it } from "vitest";
import {
 decodeOrdinaryOriginChallenge, decodeOrdinaryOriginOriginal, ordinaryOriginSigningBytes,
} from "../src/host-wake-receiving/ordinary-origin-wire";

const now = 1_800_000_000_000;
const original = {
 version: 1,
 ha_install_id: "install",
 transport_operation_id: "paired-transport",
 pairing_generation: "generation",
 role_operation_id: "11111111-2222-4333-8444-999999999999",
 selected_ha_origin_sha256: "da2c907150f7fe0cd4dd12d7570e92131ef7cf0fe0c54d0f9f9dd75bb9a8f1e1",
 session_binding_sha256: "9b8e66e741200b33a7714f85434938b6269bcf44a9c1768f9f37b3e9cf0fe606",
 consent_generation: "11111111-2222-4333-8444-666666666666",
 original_authorize_request_sha256: "a".repeat(64),
 issued_at_ms: now,
 expires_at_ms: now + 12_000,
};
const challenge = {
 version: 1,
 audience: "djconnect-host-wake-ordinary-paired-origin",
 challenge_id: "11111111-2222-4333-8444-777777777777",
 nonce_b64url: "A".repeat(43),
 expires_at_ms: now + 4000,
};

describe("ordinary host wake paired origin wire", () => {
 it("matches the Swift and Core paired-origin transcript", async () => {
  const request = decodeOrdinaryOriginOriginal(original, now);
  const nonce = decodeOrdinaryOriginChallenge(challenge, now, request);
  const digest = await crypto.subtle.digest("SHA-256", ordinaryOriginSigningBytes(nonce, request));
  expect(new Uint8Array(digest).toHex()).toBe("2d903a1689ecc3291a9d2d5a27bf9256a586f0b67941c0528d2922499dcb44fd");
 });
 it("refuses a raw URL, caller policy or invalid validity window", () => {
  for (const change of [
   { selected_ha_origin_sha256: "https://ha.example.test" },
   { deployment_policy_sha256: "0".repeat(64) },
   { issued_at_ms: now + 1001 },
   { expires_at_ms: now },
   { expires_at_ms: now + 15_001 },
  ]) {
   expect(() => decodeOrdinaryOriginOriginal({ ...original, ...change }, now)).toThrow();
  }
 });
 it("refuses a noncanonical, competing or expired challenge", () => {
  const request = decodeOrdinaryOriginOriginal(original, now);
  for (const change of [
   { audience: "djconnect-installation-paired-transport" },
   { challenge_id: "11111111-2222-3333-8444-777777777777" },
   { nonce_b64url: "A".repeat(42) },
   { nonce_b64url: "A".repeat(43) + "=" },
   { expires_at_ms: now },
   { expires_at_ms: now + 5001 },
  ]) {
   expect(() => decodeOrdinaryOriginChallenge({ ...challenge, ...change }, now, request)).toThrow();
  }
 });
});
