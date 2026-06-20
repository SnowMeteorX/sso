import { strict as assert } from "node:assert";
import { before, describe, it } from "node:test";

import { loadConfig } from "../src/config.js";
import { createCodeVerifier, exportPublicJwk, signJwt, verifyJwt } from "../src/crypto.js";
import { InviteService } from "../src/invite-service.js";
import { OidcService } from "../src/oidc-service.js";
import { MemoryStore } from "../src/store.js";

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
  privateJwk.kid = "test-key";
  privateJwk.alg = "RS256";
  privateJwk.use = "sig";
});

function createService() {
  const store = new MemoryStore();
  const config = loadConfig({
    ISSUER: "https://sso.example.com",
    OIDC_CLIENT_ID: "openai-client",
    OIDC_CLIENT_SECRET: "secret",
    ALLOWED_REDIRECT_URIS: "https://auth.openai.com/oidc/callback",
    ACCOUNT_DOMAIN: "example.com",
    PRIVATE_JWK: JSON.stringify(privateJwk),
    ADMIN_TOKEN: "admin"
  });
  return {
    store,
    config,
    service: new OidcService({ store, config, now: () => new Date("2026-06-08T00:00:00.000Z") })
  };
}

describe("OIDC 服務", () => {
  it("discovery metadata 會回傳必要端點", () => {
    const { service } = createService();

    const metadata = service.getDiscoveryMetadata();

    assert.equal(metadata.issuer, "https://sso.example.com");
    assert.equal(metadata.authorization_endpoint, "https://sso.example.com/authorize");
    assert.equal(metadata.token_endpoint, "https://sso.example.com/token");
    assert.equal(metadata.jwks_uri, "https://sso.example.com/jwks.json");
    assert.deepEqual(metadata.response_types_supported, ["code"]);
  });

  it("JWKS 只會公開公鑰欄位", async () => {
    const jwk = await exportPublicJwk(privateJwk);

    assert.equal(jwk.kid, "test-key");
    assert.equal(jwk.alg, "RS256");
    assert.equal(jwk.kty, "RSA");
    assert.ok(jwk.n);
    assert.ok(jwk.e);
    assert.equal(jwk.d, undefined);
    assert.equal(jwk.ext, undefined);
    assert.deepEqual(Object.keys(jwk).sort(), ["alg", "e", "kid", "kty", "n", "use"]);
  });

  it("未知 client 或 redirect URI 會被拒絕", () => {
    const { service } = createService();

    assert.throws(
      () =>
        service.validateAuthorizeRequest(
          new URLSearchParams({
            client_id: "wrong",
            redirect_uri: "https://auth.openai.com/oidc/callback",
            response_type: "code",
            scope: "openid email"
          })
        ),
      /不允許的 OIDC client/
    );

    assert.throws(
      () =>
        service.validateAuthorizeRequest(
          new URLSearchParams({
            client_id: "openai-client",
            redirect_uri: "https://evil.example.com/callback",
            response_type: "code",
            scope: "openid email"
          })
        ),
      /不允許的 redirect_uri/
    );
  });

  it("有效授權碼可以交換 id_token 並且只能使用一次", async () => {
    const { store, service, config } = createService();
    await store.createInviteCode({ code: "JOIN", maxUses: 100 });
    const inviteService = new InviteService(store, { accountDomain: config.accountDomain });
    const user = await inviteService.loginWithInvite({
      email: "user@example.com",
      inviteCode: "JOIN"
    });

    const authCode = await service.createAuthorizationCode({
      user,
      clientId: "openai-client",
      redirectUri: "https://auth.openai.com/oidc/callback",
      scope: "openid email profile",
      nonce: "nonce-1"
    });

    const token = await service.exchangeCode({
      code: authCode.code,
      clientId: "openai-client",
      clientSecret: "secret",
      redirectUri: "https://auth.openai.com/oidc/callback"
    });

    assert.equal(token.token_type, "Bearer");
    assert.equal(token.expires_in, 3600);
    const claims = await verifyJwt(token.id_token, JSON.parse(config.privateJwk));
    assert.equal(claims.iss, "https://sso.example.com");
    assert.equal(claims.aud, "openai-client");
    assert.equal(claims.email, "user@example.com");
    assert.equal(claims.given_name, "Neko");
    assert.equal(claims.family_name, "Maau");
    assert.equal(claims.nonce, "nonce-1");

    await assert.rejects(
      () =>
        service.exchangeCode({
          code: authCode.code,
          clientId: "openai-client",
          clientSecret: "secret",
          redirectUri: "https://auth.openai.com/oidc/callback"
        }),
      /授權碼無效或已使用/
    );
  });

  it("錯誤 client secret 會被拒絕", async () => {
    const { store, service, config } = createService();
    await store.createInviteCode({ code: "JOIN", maxUses: 100 });
    const user = await new InviteService(store, { accountDomain: config.accountDomain }).loginWithInvite({
      email: "user@example.com",
      inviteCode: "JOIN"
    });
    const authCode = await service.createAuthorizationCode({
      user,
      clientId: "openai-client",
      redirectUri: "https://auth.openai.com/oidc/callback",
      scope: "openid email"
    });

    await assert.rejects(
      () =>
        service.exchangeCode({
          code: authCode.code,
          clientId: "openai-client",
          clientSecret: "bad-secret",
          redirectUri: "https://auth.openai.com/oidc/callback"
        }),
      /client_secret 驗證失敗/
    );
  });

  it("PKCE 驗證碼可以產生符合 OIDC 的挑戰值", async () => {
    const challenge = await createCodeVerifier("plain-verifier");

    assert.match(challenge, /^[A-Za-z0-9_-]+$/);
    assert.equal(challenge.includes("="), false);
  });

  it("JWT 簽名會包含指定標頭與宣告", async () => {
    const jwt = await signJwt({
      privateJwk,
      claims: { iss: "issuer", sub: "subject", aud: "audience" },
      now: () => new Date("2026-06-08T00:00:00.000Z")
    });

    const claims = await verifyJwt(jwt, privateJwk);
    assert.equal(claims.sub, "subject");
    assert.equal(claims.iat, 1780876800);
  });

  it("rejects response_type other than 'code'", () => {
    const { service } = createService();

    assert.throws(
      () =>
        service.validateAuthorizeRequest(
          new URLSearchParams({
            client_id: "openai-client",
            redirect_uri: "https://auth.openai.com/oidc/callback",
            response_type: "token",
            scope: "openid email"
          })
        ),
      /只支援.*authorization code flow/
    );
  });

  it("rejects scope without openid", () => {
    const { service } = createService();

    assert.throws(
      () =>
        service.validateAuthorizeRequest(
          new URLSearchParams({
            client_id: "openai-client",
            redirect_uri: "https://auth.openai.com/oidc/callback",
            response_type: "code",
            scope: "email profile"
          })
        ),
      /scope 必.*包.*openid/
    );
  });

  it("getUserInfo returns user claims for existing user", async () => {
    const { store, service, config } = createService();
    await store.createInviteCode({ code: "JOIN", maxUses: 100 });
    const inviteService = new InviteService(store, { accountDomain: config.accountDomain });
    await inviteService.loginWithInvite({
      email: "info@example.com",
      displayName: "Alice Wonder",
      inviteCode: "JOIN"
    });

    const userInfo = await service.getUserInfo("info@example.com");

    assert.equal(userInfo.sub, "info@example.com");
    assert.equal(userInfo.email, "info@example.com");
    assert.equal(userInfo.email_verified, true);
    assert.equal(userInfo.name, "Alice Wonder");
    assert.equal(userInfo.given_name, "Alice");
    assert.equal(userInfo.family_name, "Wonder");
  });

  it("getUserInfo throws for non-existent user", async () => {
    const { service } = createService();

    await assert.rejects(
      () => service.getUserInfo("nobody@example.com"),
      /找.*到.*用/
    );
  });

  it("requirePrivateJwk throws when PRIVATE_JWK is not configured", () => {
    const store = new MemoryStore();
    const config = loadConfig({
      ISSUER: "https://sso.example.com",
      OIDC_CLIENT_ID: "openai-client",
      OIDC_CLIENT_SECRET: "secret",
      ALLOWED_REDIRECT_URIS: "https://auth.openai.com/oidc/callback",
      ACCOUNT_DOMAIN: "example.com"
    });
    const service = new OidcService({ store, config });

    assert.throws(
      () => service.requirePrivateJwk(),
      /缺.*必.*設.*PRIVATE_JWK/
    );
  });

  it("requirePrivateJwk throws for invalid JSON", () => {
    const store = new MemoryStore();
    const config = loadConfig({
      ISSUER: "https://sso.example.com",
      OIDC_CLIENT_ID: "openai-client",
      OIDC_CLIENT_SECRET: "secret",
      ALLOWED_REDIRECT_URIS: "https://auth.openai.com/oidc/callback",
      ACCOUNT_DOMAIN: "example.com",
      PRIVATE_JWK: "not-valid-json"
    });
    const service = new OidcService({ store, config });

    assert.throws(
      () => service.requirePrivateJwk(),
      /PRIVATE_JWK 必.*是.*效.*JSON/
    );
  });

  it("requirePrivateJwk throws when kid is missing", () => {
    const store = new MemoryStore();
    const config = loadConfig({
      ISSUER: "https://sso.example.com",
      OIDC_CLIENT_ID: "openai-client",
      OIDC_CLIENT_SECRET: "secret",
      ALLOWED_REDIRECT_URIS: "https://auth.openai.com/oidc/callback",
      ACCOUNT_DOMAIN: "example.com",
      PRIVATE_JWK: JSON.stringify({ kty: "RSA", n: "abc", e: "AQAB" })
    });
    const service = new OidcService({ store, config });

    assert.throws(
      () => service.requirePrivateJwk(),
      /PRIVATE_JWK 必.*包.*kid/
    );
  });

  it("exchangeCode rejects expired authorization code", async () => {
    const { store, config } = createService();
    const pastNow = () => new Date("2020-01-01T00:00:00.000Z");
    const service = new OidcService({ store, config, now: pastNow });
    await store.createInviteCode({ code: "JOIN", maxUses: 100 });
    const inviteService = new InviteService(store, { accountDomain: config.accountDomain });
    const user = await inviteService.loginWithInvite({
      email: "expired@example.com",
      inviteCode: "JOIN"
    });
    const authCode = await service.createAuthorizationCode({
      user,
      clientId: "openai-client",
      redirectUri: "https://auth.openai.com/oidc/callback",
      scope: "openid email"
    });

    const futureService = new OidcService({
      store,
      config,
      now: () => new Date("2099-01-01T00:00:00.000Z")
    });

    await assert.rejects(
      () =>
        futureService.exchangeCode({
          code: authCode.code,
          clientId: "openai-client",
          clientSecret: "secret",
          redirectUri: "https://auth.openai.com/oidc/callback"
        }),
      /授權碼.*過/
    );
  });

  it("exchangeCode rejects mismatched redirectUri", async () => {
    const { store, service, config } = createService();
    await store.createInviteCode({ code: "JOIN", maxUses: 100 });
    const inviteService = new InviteService(store, { accountDomain: config.accountDomain });
    const user = await inviteService.loginWithInvite({
      email: "mismatch@example.com",
      inviteCode: "JOIN"
    });
    const authCode = await service.createAuthorizationCode({
      user,
      clientId: "openai-client",
      redirectUri: "https://auth.openai.com/oidc/callback",
      scope: "openid email"
    });

    await assert.rejects(
      () =>
        service.exchangeCode({
          code: authCode.code,
          clientId: "openai-client",
          clientSecret: "secret",
          redirectUri: "https://evil.example.com/callback"
        }),
      /授權碼.*求.*一/
    );
  });

  it("exchangeCode validates PKCE code_verifier when code_challenge is present", async () => {
    const { store, service, config } = createService();
    await store.createInviteCode({ code: "JOIN", maxUses: 100 });
    const inviteService = new InviteService(store, { accountDomain: config.accountDomain });
    const user = await inviteService.loginWithInvite({
      email: "pkce@example.com",
      inviteCode: "JOIN"
    });
    const challenge = await createCodeVerifier("my-verifier-string");
    const authCode = await service.createAuthorizationCode({
      user,
      clientId: "openai-client",
      redirectUri: "https://auth.openai.com/oidc/callback",
      scope: "openid email",
      codeChallenge: challenge,
      codeChallengeMethod: "S256"
    });

    await assert.rejects(
      () =>
        service.exchangeCode({
          code: authCode.code,
          clientId: "openai-client",
          clientSecret: "secret",
          redirectUri: "https://auth.openai.com/oidc/callback",
          codeVerifier: "wrong-verifier"
        }),
      /PKCE 驗.*失/
    );
  });

  it("exchangeCode rejects missing PKCE verifier when challenge is set", async () => {
    const { store, service, config } = createService();
    await store.createInviteCode({ code: "JOIN", maxUses: 100 });
    const inviteService = new InviteService(store, { accountDomain: config.accountDomain });
    const user = await inviteService.loginWithInvite({
      email: "pkce2@example.com",
      inviteCode: "JOIN"
    });
    const challenge = await createCodeVerifier("verifier-value");
    const authCode = await service.createAuthorizationCode({
      user,
      clientId: "openai-client",
      redirectUri: "https://auth.openai.com/oidc/callback",
      scope: "openid email",
      codeChallenge: challenge,
      codeChallengeMethod: "S256"
    });

    await assert.rejects(
      () =>
        service.exchangeCode({
          code: authCode.code,
          clientId: "openai-client",
          clientSecret: "secret",
          redirectUri: "https://auth.openai.com/oidc/callback"
        }),
      /缺.*PKCE.*code_verifier/
    );
  });

  it("exchangeCode succeeds with correct PKCE verifier", async () => {
    const { store, service, config } = createService();
    await store.createInviteCode({ code: "JOIN", maxUses: 100 });
    const inviteService = new InviteService(store, { accountDomain: config.accountDomain });
    const user = await inviteService.loginWithInvite({
      email: "pkce-ok@example.com",
      inviteCode: "JOIN"
    });
    const verifier = "my-correct-verifier-string";
    const challenge = await createCodeVerifier(verifier);
    const authCode = await service.createAuthorizationCode({
      user,
      clientId: "openai-client",
      redirectUri: "https://auth.openai.com/oidc/callback",
      scope: "openid email",
      codeChallenge: challenge,
      codeChallengeMethod: "S256"
    });

    const token = await service.exchangeCode({
      code: authCode.code,
      clientId: "openai-client",
      clientSecret: "secret",
      redirectUri: "https://auth.openai.com/oidc/callback",
      codeVerifier: verifier
    });

    assert.equal(token.token_type, "Bearer");
    assert.ok(token.access_token);
    assert.ok(token.id_token);
  });

  it("splitDisplayName uses email prefix when displayName is a single word", async () => {
    const { store, service, config } = createService();
    await store.createInviteCode({ code: "JOIN", maxUses: 100 });
    const inviteService = new InviteService(store, { accountDomain: config.accountDomain });
    await inviteService.loginWithInvite({
      email: "solo@example.com",
      displayName: "Solo",
      inviteCode: "JOIN"
    });

    const userInfo = await service.getUserInfo("solo@example.com");

    assert.equal(userInfo.given_name, "Solo");
    assert.equal(userInfo.family_name, "Solo");
  });

  it("splitDisplayName handles multi-word display names", async () => {
    const { store, service, config } = createService();
    await store.createInviteCode({ code: "JOIN", maxUses: 100 });
    const inviteService = new InviteService(store, { accountDomain: config.accountDomain });
    await inviteService.loginWithInvite({
      email: "multi@example.com",
      displayName: "Jean Luc Picard",
      inviteCode: "JOIN"
    });

    const userInfo = await service.getUserInfo("multi@example.com");

    assert.equal(userInfo.given_name, "Jean");
    assert.equal(userInfo.family_name, "Luc Picard");
  });

  it("id_token omits nonce claim when nonce is empty", async () => {
    const { store, service, config } = createService();
    await store.createInviteCode({ code: "JOIN", maxUses: 100 });
    const inviteService = new InviteService(store, { accountDomain: config.accountDomain });
    const user = await inviteService.loginWithInvite({
      email: "nononce@example.com",
      inviteCode: "JOIN"
    });
    const authCode = await service.createAuthorizationCode({
      user,
      clientId: "openai-client",
      redirectUri: "https://auth.openai.com/oidc/callback",
      scope: "openid email",
      nonce: ""
    });

    const token = await service.exchangeCode({
      code: authCode.code,
      clientId: "openai-client",
      clientSecret: "secret",
      redirectUri: "https://auth.openai.com/oidc/callback"
    });

    const claims = await verifyJwt(token.id_token, JSON.parse(config.privateJwk));
    assert.equal(claims.nonce, undefined);
  });
});
