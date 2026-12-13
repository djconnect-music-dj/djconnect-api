import { beforeAll, describe, expect, it, vi } from "vitest";
import { createSurfaceProvider, type ProviderConfiguration } from "../src/surface-push/provider";
import { openRealmProvider } from "../src/surface-push/realm-provider";

const NOW = Date.UTC(2026, 9, 22), REFRESH = 50 * 60000;
let configuration: ProviderConfiguration, publicKey: CryptoKey;
function decode(segment: string): Uint8Array {
 return Uint8Array.from(atob(segment.replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0));
}
async function valid(token: string, key: CryptoKey = publicKey): Promise<boolean> {
 const [header, claims, signature] = token.split(".") as [string, string, string];
 return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, decode(signature), new TextEncoder().encode(header + "." + claims));
}
describe("server-owned surface APNs provider with local software keys only", () => {
 beforeAll(async () => {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
  publicKey = pair.publicKey;
  const bytes = new Uint8Array((await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer);
  configuration = { APNS_TEAM_ID: "TEAM123456", APNS_KEY_ID: "KEY1234567", APNS_PRIVATE_KEY: "-----BEGIN PRIVATE KEY-----\n" + btoa(String.fromCharCode(...bytes)) + "\n-----END PRIVATE KEY-----" };
 });
 it("produces an independently verified ES256 JWT with only exact Apple header/claims", async () => {
  const token = await createSurfaceProvider(configuration, () => NOW).authorizeProvider();
  const [header, claims, signature] = token.split(".") as [string, string, string];
  expect(JSON.parse(new TextDecoder().decode(decode(header)))).toEqual({ alg: "ES256", kid: configuration.APNS_KEY_ID });
  expect(JSON.parse(new TextDecoder().decode(decode(claims)))).toEqual({ iss: configuration.APNS_TEAM_ID, iat: NOW / 1000 });
  expect(decode(signature)).toHaveLength(64); expect(await valid(token)).toBe(true);
  expect(await valid(header + "." + claims + "A." + signature)).toBe(false);
 });
 it("coalesces concurrent first signing and reuses the same token until the fixed refresh deadline", async () => {
  let clock = NOW; const provider = createSurfaceProvider(configuration, () => clock), signing = vi.spyOn(crypto.subtle, "sign");
  try {
   const tokens = await Promise.all(Array.from({ length: 8 }, () => provider.authorizeProvider()));
   expect(new Set(tokens).size).toBe(1); expect(signing).toHaveBeenCalledTimes(1);
   clock = NOW + REFRESH - 1; expect(await provider.authorizeProvider()).toBe(tokens[0]); expect(signing).toHaveBeenCalledTimes(1);
   clock = NOW + REFRESH;
   const rotated = await Promise.all([provider.authorizeProvider(), provider.authorizeProvider()]);
   expect(rotated[0]).toBe(rotated[1]); expect(rotated[0]).not.toBe(tokens[0]); expect(await valid(rotated[0]!)).toBe(true); expect(signing).toHaveBeenCalledTimes(2);
  } finally { signing.mockRestore(); }
 });
 it("reuses a provider token across channel requests and keeps each realm independent", async () => {
  const signing = vi.spyOn(crypto.subtle, "sign");
  const first = openRealmProvider("sandbox", configuration);
  const second = openRealmProvider("sandbox", {...configuration});
  const production = openRealmProvider("production", {...configuration, APNS_KEY_ID:"PROD123456"});
  try {
   const [one, two, prod] = await Promise.all([
    first.authorizeProvider(), second.authorizeProvider(), production.authorizeProvider()
   ]);
   expect(one).toBe(two);
   expect(one).not.toBe(prod);
   expect(signing).toHaveBeenCalledTimes(2);
   first.close();
   await expect(first.authorizeProvider()).rejects.toMatchObject({code:"surface_provider_not_admitted"});
   await expect(second.authorizeProvider()).resolves.toBe(two);
   await expect(production.authorizeProvider()).resolves.toBe(prod);
   expect(signing).toHaveBeenCalledTimes(2);
  } finally { signing.mockRestore(); first.close(); second.close(); production.close(); }
 });
 it("keeps two same-realm role signers and the other realm independently live while real signing overlaps", async () => {
  const pair = await crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"}, true, ["sign", "verify"]);
  if (!("privateKey" in pair)) throw new Error("Expected an ECDSA key pair");
  const exported = await crypto.subtle.exportKey("pkcs8", pair.privateKey);
  if (!(exported instanceof ArrayBuffer)) throw new Error("Expected PKCS8 bytes");
  const bytes = new Uint8Array(exported);
  const roleA = {...configuration, APNS_KEY_ID: "ROLEA12345"};
  const roleB = {...configuration, APNS_KEY_ID: "ROLEB12345",
   APNS_PRIVATE_KEY: "-----BEGIN PRIVATE KEY-----\n" + btoa(String.fromCharCode(...bytes)) + "\n-----END PRIVATE KEY-----"};
  const [a, b, other, aPeer, rotated] = [
   openRealmProvider("sandbox", roleA), openRealmProvider("sandbox", roleB),
   openRealmProvider("production", roleB), openRealmProvider("sandbox", roleA),
   openRealmProvider("sandbox", {...roleB, APNS_KEY_ID: roleA.APNS_KEY_ID}),
  ];
  const original = crypto.subtle.sign.bind(crypto.subtle);
  let release!: () => void, started!: () => void;
  const firstSignRunning = new Promise<void>(resolve => { started = resolve; });
  const waitForRelease = new Promise<void>(resolve => { release = resolve; });
  let count = 0;
  const sign = vi.spyOn(crypto.subtle, "sign").mockImplementation(async (...args) => {
   if (++count === 1) { started(); await waitForRelease; }
   return original(...args);
  });
  const first = a!.authorizeProvider();
  // Capture rejections immediately, so a broken implementation cannot leak one.
  const firstResult = first.then(token => ({token}), error => ({error}));
  try {
   await firstSignRunning;
   const peer = aPeer!.authorizeProvider();
   const [bToken, otherToken, rotatedToken] = await Promise.all([
    b!.authorizeProvider(), other!.authorizeProvider(), rotated!.authorizeProvider()
   ]);
   expect(await valid(bToken, pair.publicKey)).toBe(true);
   expect(await valid(otherToken, pair.publicKey)).toBe(true);
   expect(await valid(rotatedToken, pair.publicKey)).toBe(true);
   expect(await valid(rotatedToken)).toBe(false);
   expect(sign).toHaveBeenCalledTimes(4);
   release();
   const aToken = await peer;
   expect(await firstResult).toEqual({token: aToken});
   expect(await valid(aToken)).toBe(true);
   expect(await valid(aToken, pair.publicKey)).toBe(false);
   expect(await b!.authorizeProvider()).toBe(bToken);
   expect(await other!.authorizeProvider()).toBe(otherToken);
   const kid = (jwt: string) => JSON.parse(new TextDecoder().decode(decode(jwt.split(".")[0]!))).kid;
   expect([kid(aToken), kid(bToken), kid(otherToken), kid(rotatedToken)])
    .toEqual([roleA.APNS_KEY_ID, roleB.APNS_KEY_ID, roleB.APNS_KEY_ID, roleA.APNS_KEY_ID]);
   expect(sign).toHaveBeenCalledTimes(4);
  } finally {
   release();
   await firstResult;
   sign.mockRestore();
   [a, b, other, aPeer, rotated].forEach(provider => provider!.close());
  }
 });
 it("closing an in-flight request does not close its peer's shared signer", async () => {
  const selected = {...configuration, APNS_KEY_ID: "CLOSE12345"};
  const closing = openRealmProvider("sandbox", selected);
  const peer = openRealmProvider("sandbox", selected);
  const original = crypto.subtle.sign.bind(crypto.subtle);
  let release!: () => void, entered!: () => void;
  const started = new Promise<void>(resolve => { entered = resolve; });
  const barrier = new Promise<void>(resolve => { release = resolve; });
  const sign = vi.spyOn(crypto.subtle, "sign").mockImplementation(async (...args) => {
   entered();
   await barrier;
   return original(...args);
  });
  const first = closing.authorizeProvider().then(() => null, error => error);
  try {
   await started;
   const second = peer.authorizeProvider();
   closing.close();
   release();
   expect(await first).toMatchObject({code: "surface_provider_not_admitted"});
   expect(await valid(await second)).toBe(true);
   expect(sign).toHaveBeenCalledTimes(1);
  } finally {
   release();
   await first;
   sign.mockRestore();
   closing.close(); peer.close();
  }
 });
 it("bounds the cache and does not retire any pending signer under same-realm pressure", async () => {
  let unblock!: () => void, allSigning!: () => void;
  const barrier = new Promise<void>(resolve => { unblock = resolve; });
  const started = new Promise<void>(resolve => { allSigning = resolve; });
  const original = crypto.subtle.sign.bind(crypto.subtle);
  let count = 0;
  const sign = vi.spyOn(crypto.subtle, "sign").mockImplementation(async (...args) => {
   if (++count === 16) allSigning();
   await barrier;
   return original(...args);
  });
  const providers = Array.from({length: 17}, (_, i) => openRealmProvider("sandbox", {
   ...configuration, APNS_KEY_ID: "BOUND" + String(i).padStart(5, "0"),
  }));
  const pending = Promise.allSettled(providers.slice(0, 16).map(provider => provider.authorizeProvider()));
  try {
   await started;
   await expect(providers[16]!.authorizeProvider()).rejects.toMatchObject({code: "surface_provider_not_admitted"});
   expect(sign).toHaveBeenCalledTimes(16);
   unblock();
   const results = await pending;
   expect(results.every(result => result.status === "fulfilled")).toBe(true);
   await expect(providers[16]!.authorizeProvider()).resolves.toMatch(/^ey/);
   expect(sign).toHaveBeenCalledTimes(17);
   // The oldest settled entry is now evicted; the just-used one is retained.
   await expect(providers[16]!.authorizeProvider()).resolves.toMatch(/^ey/);
   expect(sign).toHaveBeenCalledTimes(17);
  } finally {
   unblock();
   await pending;
   sign.mockRestore();
   providers.forEach(provider => provider.close());
  }
 });
 it("retires idle entries at the deadline without overriding a request's own close fence", async () => {
  const now = Math.floor(Date.now() / 1000) * 1000;
  const clock = vi.spyOn(Date, "now").mockReturnValue(now);
  const signed = vi.spyOn(crypto.subtle, "sign");
  const imported = vi.spyOn(crypto.subtle, "importKey");
  const realm = openRealmProvider("production", {...configuration, APNS_KEY_ID: "IDLE123456"});
  try {
   const token = await realm.authorizeProvider();
   clock.mockReturnValue(now + REFRESH - 1);
   expect(await realm.authorizeProvider()).toBe(token);
   expect(imported).toHaveBeenCalledTimes(1);
   // The prior read refreshed idle time, so this token refresh still reuses the key.
   clock.mockReturnValue(now + REFRESH);
   await realm.authorizeProvider();
   expect(signed).toHaveBeenCalledTimes(2);
   expect(imported).toHaveBeenCalledTimes(1);
   clock.mockReturnValue(now + 2 * REFRESH);
   await realm.authorizeProvider();
   expect(imported).toHaveBeenCalledTimes(2);
   realm.close();
   await expect(realm.authorizeProvider()).rejects.toMatchObject({code: "surface_provider_not_admitted"});
  } finally { realm.close(); imported.mockRestore(); signed.mockRestore(); clock.mockRestore(); }
 });
 it("snapshots one team/key configuration rather than switching identity through caller mutation", async () => {
  const input = { ...configuration }, provider = createSurfaceProvider(input, () => NOW);
  input.APNS_TEAM_ID = "OTHERTEAM1"; input.APNS_KEY_ID = "OTHERKEY01"; input.APNS_PRIVATE_KEY = "invalid";
  const token = await provider.authorizeProvider(); expect(await valid(token)).toBe(true);
  expect(JSON.parse(new TextDecoder().decode(decode(token.split(".")[1]!))).iss).toBe(configuration.APNS_TEAM_ID);
 });
 it("does not reuse or issue on a backwards clock", async () => {
  let clock = NOW; const provider = createSurfaceProvider(configuration, () => clock); await provider.authorizeProvider();
  clock--; await expect(provider.authorizeProvider()).rejects.toMatchObject({ code: "surface_provider_not_admitted", status: 503 });
 });
 it.each([NaN, Infinity, -1, 1.5])("refuses unqualified clock %s", async clock => {
  await expect(createSurfaceProvider(configuration, () => clock).authorizeProvider()).rejects.toMatchObject({ code: "surface_provider_not_admitted", status: 503 });
 });
 it.each(["APNS_TEAM_ID", "APNS_KEY_ID", "APNS_PRIVATE_KEY"] as const)("refuses invalid configured %s before signing", field => {
  expect(() => createSurfaceProvider({ ...configuration, [field]: "bad" })).toThrow("surface_provider_not_admitted");
 });
 it("conceals malformed PKCS8 import details and has no fallback", async () => {
  const provider = createSurfaceProvider({ ...configuration, APNS_PRIVATE_KEY: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----" }, () => NOW);
  await expect(provider.authorizeProvider()).rejects.toMatchObject({ message: "surface_provider_not_admitted", status: 503 });
 });
 it("refuses the wrong elliptic curve even inside a valid PKCS8 envelope", async () => {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign", "verify"]) as CryptoKeyPair;
  const bytes = new Uint8Array((await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer);
  const provider = createSurfaceProvider({ ...configuration, APNS_PRIVATE_KEY: "-----BEGIN PRIVATE KEY-----\n" + btoa(String.fromCharCode(...bytes)) + "\n-----END PRIVATE KEY-----" }, () => NOW);
  await expect(provider.authorizeProvider()).rejects.toMatchObject({ code: "surface_provider_not_admitted", status: 503 });
 });
 it("close permanently retires cached authorization and pending signing", async () => {
  const provider = createSurfaceProvider(configuration, () => NOW); await provider.authorizeProvider(); provider.close();
  await expect(provider.authorizeProvider()).rejects.toMatchObject({ code: "surface_provider_not_admitted" });
  const pending = createSurfaceProvider(configuration, () => NOW), token = pending.authorizeProvider(); pending.close();
  await expect(token).rejects.toMatchObject({ code: "surface_provider_not_admitted" });
  await expect(pending.authorizeProvider()).rejects.toMatchObject({ code: "surface_provider_not_admitted" });
 });
 it("a signing delay cannot publish or cache an already outdated JWT", async () => {
  let clock = NOW; const original = crypto.subtle.sign.bind(crypto.subtle);
  const signing = vi.spyOn(crypto.subtle, "sign").mockImplementation(async (...args) => { const result = await original(...args); clock = NOW + REFRESH; return result; });
  try { await expect(createSurfaceProvider(configuration, () => clock).authorizeProvider()).rejects.toMatchObject({ code: "surface_provider_not_admitted" }); }
  finally { signing.mockRestore(); }
 });
});
