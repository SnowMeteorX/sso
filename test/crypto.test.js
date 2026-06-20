import { strict as assert } from "node:assert";
import { before, describe, it } from "node:test";

import {
  createCodeVerifier,
  exportPublicJwk,
  randomUrlSafe,
  sha256Base64Url,
  signJwt,
  timingSafeEqual,
  verifyJwt
} from "../src/crypto.js";

let privateJwk;

before(async () => {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256"
    },
    true,
    ["sign", "verify"]
  );
  privateJwk = await crypto.subtle.exportKey("jwk", keyPair.privateKey);
  privateJwk.kid = "crypto-test-key";
  privateJwk.alg = "RS256";
  privateJwk.use = "sig";
});

describe("crypto utilities", () => {
  describe("signJwt and verifyJwt", () => {
    it("signs and verifies a JWT round-trip", async () => {
      const claims = {
        iss: "https://issuer.example.com",
        sub: "user@example.com",
        aud: "client-id"
      };
      const jwt = await signJwt({
        privateJwk,
        claims,
        now: () => new Date("2026-01-01T00:00:00.000Z"),
        ttlSeconds: 7200
      });

      const decoded = await verifyJwt(jwt, privateJwk);

      assert.equal(decoded.iss, "https://issuer.example.com");
      assert.equal(decoded.sub, "user@example.com");
      assert.equal(decoded.aud, "client-id");
      assert.ok(decoded.iat);
      assert.ok(decoded.exp);
      assert.equal(decoded.exp - decoded.iat, 7200);
    });

    it("verifyJwt throws for malformed JWT (missing parts)", async () => {
      await assert.rejects(
        () => verifyJwt("only-one-part", privateJwk),
        /JWT 格.*不.*確/
      );
      await assert.rejects(
        () => verifyJwt("two.parts", privateJwk),
        /JWT 格.*不.*確/
      );
    });

    it("verifyJwt throws for invalid signature", async () => {
      const jwt = await signJwt({
        privateJwk,
        claims: { sub: "test" },
        now: () => new Date()
      });
      const parts = jwt.split(".");
      parts[2] = "invalid-signature-data";

      await assert.rejects(
        () => verifyJwt(parts.join("."), privateJwk),
        /JWT 簽.*驗.*失/
      );
    });
  });

  describe("exportPublicJwk", () => {
    it("extracts only public key fields from RSA JWK", async () => {
      const publicJwk = await exportPublicJwk(privateJwk);

      assert.equal(publicJwk.kty, "RSA");
      assert.equal(publicJwk.alg, "RS256");
      assert.equal(publicJwk.kid, "crypto-test-key");
      assert.equal(publicJwk.use, "sig");
      assert.ok(publicJwk.n);
      assert.ok(publicJwk.e);
      assert.equal(publicJwk.d, undefined);
      assert.equal(publicJwk.p, undefined);
      assert.equal(publicJwk.q, undefined);
    });

    it("throws for non-RSA JWK", async () => {
      await assert.rejects(
        () => exportPublicJwk({ kty: "EC", x: "x", y: "y" }),
        /PRIVATE_JWK 必.*是.*RSA JWK/
      );
    });

    it("throws for RSA JWK missing n or e", async () => {
      await assert.rejects(
        () => exportPublicJwk({ kty: "RSA", n: "abc" }),
        /PRIVATE_JWK 必.*是.*RSA JWK/
      );
    });
  });

  describe("randomUrlSafe", () => {
    it("generates URL-safe base64 string of expected length", () => {
      const result = randomUrlSafe(32);

      assert.match(result, /^[A-Za-z0-9_-]+$/);
      assert.ok(result.length > 0);
    });

    it("generates different values each time", () => {
      const a = randomUrlSafe(16);
      const b = randomUrlSafe(16);

      assert.notEqual(a, b);
    });
  });

  describe("createCodeVerifier", () => {
    it("produces a URL-safe base64 SHA-256 hash", async () => {
      const result = await createCodeVerifier("test-verifier");

      assert.match(result, /^[A-Za-z0-9_-]+$/);
      assert.ok(!result.includes("="));
    });

    it("produces consistent hash for same input", async () => {
      const a = await createCodeVerifier("same-input");
      const b = await createCodeVerifier("same-input");

      assert.equal(a, b);
    });

    it("produces different hashes for different inputs", async () => {
      const a = await createCodeVerifier("input-a");
      const b = await createCodeVerifier("input-b");

      assert.notEqual(a, b);
    });
  });

  describe("sha256Base64Url", () => {
    it("produces URL-safe base64 SHA-256 digest", async () => {
      const result = await sha256Base64Url("hello");

      assert.match(result, /^[A-Za-z0-9_-]+$/);
      assert.ok(result.length > 0);
    });

    it("produces consistent results", async () => {
      const a = await sha256Base64Url("consistent");
      const b = await sha256Base64Url("consistent");

      assert.equal(a, b);
    });
  });

  describe("timingSafeEqual", () => {
    it("returns true for equal strings", () => {
      assert.equal(timingSafeEqual("hello", "hello"), true);
    });

    it("returns false for different strings", () => {
      assert.equal(timingSafeEqual("hello", "world"), false);
    });

    it("returns false for different length strings", () => {
      assert.equal(timingSafeEqual("short", "much-longer-string"), false);
    });

    it("handles null and undefined gracefully", () => {
      assert.equal(timingSafeEqual(null, null), true);
      assert.equal(timingSafeEqual(undefined, undefined), true);
      assert.equal(timingSafeEqual(null, "value"), false);
      assert.equal(timingSafeEqual("value", null), false);
    });

    it("handles empty strings", () => {
      assert.equal(timingSafeEqual("", ""), true);
      assert.equal(timingSafeEqual("", "x"), false);
    });
  });
});
