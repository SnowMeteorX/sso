import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { loadConfig } from "../src/config.js";

const VALID_ENV = {
  ISSUER: "https://sso.example.com",
  OIDC_CLIENT_ID: "openai-sso",
  ALLOWED_REDIRECT_URIS: "https://auth.openai.com/callback",
  ACCOUNT_DOMAIN: "example.com"
};

describe("loadConfig", () => {
  it("loads a valid minimal configuration", () => {
    const config = loadConfig(VALID_ENV);

    assert.equal(config.issuer, "https://sso.example.com");
    assert.equal(config.clientId, "openai-sso");
    assert.deepEqual(config.redirectUris, ["https://auth.openai.com/callback"]);
    assert.equal(config.accountDomain, "example.com");
  });

  it("strips trailing slashes from ISSUER", () => {
    const config = loadConfig({ ...VALID_ENV, ISSUER: "https://sso.example.com///" });

    assert.equal(config.issuer, "https://sso.example.com");
  });

  it("parses multiple redirect URIs from comma-separated string", () => {
    const config = loadConfig({
      ...VALID_ENV,
      ALLOWED_REDIRECT_URIS: "https://a.com/cb, https://b.com/cb , https://c.com/cb"
    });

    assert.deepEqual(config.redirectUris, [
      "https://a.com/cb",
      "https://b.com/cb",
      "https://c.com/cb"
    ]);
  });

  it("filters out empty entries from ALLOWED_REDIRECT_URIS", () => {
    const config = loadConfig({
      ...VALID_ENV,
      ALLOWED_REDIRECT_URIS: "https://a.com/cb,,, , https://b.com/cb"
    });

    assert.deepEqual(config.redirectUris, [
      "https://a.com/cb",
      "https://b.com/cb"
    ]);
  });

  it("throws when ALLOWED_REDIRECT_URIS results in empty list", () => {
    assert.throws(
      () => loadConfig({ ...VALID_ENV, ALLOWED_REDIRECT_URIS: ",,," }),
      /ALLOWED_REDIRECT_URIS.*至.*需.*一.*redirect_uri/
    );
  });

  it("throws when ISSUER is missing", () => {
    assert.throws(
      () => loadConfig({ ...VALID_ENV, ISSUER: "" }),
      /缺.*必.*設.*ISSUER/
    );
  });

  it("throws when ISSUER is not a valid URL", () => {
    assert.throws(
      () => loadConfig({ ...VALID_ENV, ISSUER: "not-a-url" }),
      /ISSUER 必.*是.*效.*URL/
    );
  });

  it("throws when OIDC_CLIENT_ID is missing", () => {
    assert.throws(
      () => loadConfig({ ...VALID_ENV, OIDC_CLIENT_ID: "" }),
      /缺.*必.*設.*OIDC_CLIENT_ID/
    );
  });

  it("throws when ACCOUNT_DOMAIN is missing", () => {
    assert.throws(
      () => loadConfig({ ...VALID_ENV, ACCOUNT_DOMAIN: "" }),
      /缺.*必.*設.*ACCOUNT_DOMAIN/
    );
  });

  it("throws when ACCOUNT_DOMAIN is invalid", () => {
    assert.throws(
      () => loadConfig({ ...VALID_ENV, ACCOUNT_DOMAIN: "-invalid-.com" }),
      /ACCOUNT_DOMAIN 必.*是.*效.*名/
    );
  });

  it("normalizes ACCOUNT_DOMAIN by stripping leading @ and trailing dot", () => {
    const config = loadConfig({ ...VALID_ENV, ACCOUNT_DOMAIN: "@Example.COM." });

    assert.equal(config.accountDomain, "example.com");
  });

  it("parses optional OPENAI_LOGIN_URL when provided", () => {
    const config = loadConfig({
      ...VALID_ENV,
      OPENAI_LOGIN_URL: "https://chatgpt.com/auth/login"
    });

    assert.equal(config.openaiLoginUrl, "https://chatgpt.com/auth/login");
  });

  it("returns empty string when OPENAI_LOGIN_URL is not provided", () => {
    const config = loadConfig(VALID_ENV);

    assert.equal(config.openaiLoginUrl, "");
  });

  it("throws when OPENAI_LOGIN_URL is not a valid URL", () => {
    assert.throws(
      () => loadConfig({ ...VALID_ENV, OPENAI_LOGIN_URL: "not-valid" }),
      /OPENAI_LOGIN_URL 必.*是.*效.*URL/
    );
  });

  it("uses default TTL values when not specified", () => {
    const config = loadConfig(VALID_ENV);

    assert.equal(config.authorizationCodeTtlSeconds, 300);
    assert.equal(config.tokenTtlSeconds, 3600);
  });

  it("parses custom TTL values", () => {
    const config = loadConfig({
      ...VALID_ENV,
      AUTHORIZATION_CODE_TTL_SECONDS: "600",
      TOKEN_TTL_SECONDS: "1800"
    });

    assert.equal(config.authorizationCodeTtlSeconds, 600);
    assert.equal(config.tokenTtlSeconds, 1800);
  });

  it("returns optional fields as empty strings when not provided", () => {
    const config = loadConfig(VALID_ENV);

    assert.equal(config.clientSecret, "");
    assert.equal(config.privateJwk, "");
    assert.equal(config.adminToken, "");
    assert.equal(config.turnstileSiteKey, "");
    assert.equal(config.turnstileSecretKey, "");
  });
});
