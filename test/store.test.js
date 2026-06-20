import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import {
  D1Store,
  DEFAULT_DISPLAY_NAME,
  MemoryStore,
  normalizeEmail,
  normalizeInviteCode
} from "../src/store.js";

// --- Helper: Minimal D1 mock ---

function createMockDb() {
  const tables = {
    invite_codes: [],
    users: [],
    authorization_codes: []
  };

  function matchWhere(row, conditions) {
    return Object.entries(conditions).every(([key, value]) => {
      if (value === null) return row[key] == null;
      return row[key] === value;
    });
  }

  function createStatement(sql) {
    let boundParams = [];
    return {
      bind(...params) {
        boundParams = params;
        return this;
      },
      async run() {
        const normalizedSql = sql.replace(/\s+/g, " ").trim();
        let changes = 0;

        if (normalizedSql.startsWith("INSERT INTO invite_codes")) {
          const existing = tables.invite_codes.find(
            (r) => r.code === boundParams[0]
          );
          if (existing) {
            existing.max_uses = boundParams[1];
            existing.enabled = boundParams[2];
            changes = 1;
          } else {
            tables.invite_codes.push({
              code: boundParams[0],
              max_uses: boundParams[1],
              used_count: 0,
              enabled: boundParams[2],
              created_at: boundParams[3]
            });
            changes = 1;
          }
        } else if (normalizedSql.startsWith("UPDATE invite_codes")) {
          const row = tables.invite_codes.find(
            (r) =>
              r.code === boundParams[0] &&
              r.enabled === 1 &&
              r.used_count < r.max_uses
          );
          if (row) {
            row.used_count += 1;
            changes = 1;
          }
        } else if (normalizedSql.startsWith("INSERT OR IGNORE INTO users")) {
          const existing = tables.users.find(
            (r) => r.email === boundParams[0]
          );
          if (!existing) {
            tables.users.push({
              email: boundParams[0],
              display_name: boundParams[1],
              invite_code: boundParams[2],
              created_at: boundParams[3],
              last_login_at: boundParams[4]
            });
            changes = 1;
          }
        } else if (normalizedSql.startsWith("UPDATE users SET last_login_at")) {
          const row = tables.users.find((r) => r.email === boundParams[1]);
          if (row) {
            row.last_login_at = boundParams[0];
            changes = 1;
          }
        } else if (
          normalizedSql.startsWith("INSERT INTO authorization_codes")
        ) {
          tables.authorization_codes.push({
            code: boundParams[0],
            email: boundParams[1],
            client_id: boundParams[2],
            redirect_uri: boundParams[3],
            scope: boundParams[4],
            nonce: boundParams[5],
            code_challenge: boundParams[6],
            code_challenge_method: boundParams[7],
            expires_at: boundParams[8],
            used_at: null,
            created_at: boundParams[9]
          });
          changes = 1;
        } else if (
          normalizedSql.startsWith("UPDATE authorization_codes SET used_at")
        ) {
          const row = tables.authorization_codes.find(
            (r) => r.code === boundParams[1] && r.used_at == null
          );
          if (row) {
            row.used_at = boundParams[0];
            changes = 1;
          }
        }

        return { meta: { changes } };
      },
      async first() {
        const normalizedSql = sql.replace(/\s+/g, " ").trim();

        if (normalizedSql.includes("FROM invite_codes")) {
          return (
            tables.invite_codes.find((r) => r.code === boundParams[0]) || null
          );
        }
        if (normalizedSql.includes("FROM users")) {
          return (
            tables.users.find((r) => r.email === boundParams[0]) || null
          );
        }
        if (normalizedSql.includes("FROM authorization_codes")) {
          return (
            tables.authorization_codes.find(
              (r) => r.code === boundParams[0]
            ) || null
          );
        }
        return null;
      }
    };
  }

  return {
    prepare(sql) {
      return createStatement(sql);
    },
    _tables: tables
  };
}

// --- D1Store tests ---

describe("D1Store", () => {
  describe("createInviteCode", () => {
    it("creates a new invite code and returns it", async () => {
      const db = createMockDb();
      const store = new D1Store(db);

      const result = await store.createInviteCode({
        code: "WELCOME",
        maxUses: 50,
        enabled: true
      });

      assert.equal(result.code, "WELCOME");
      assert.equal(result.maxUses, 50);
      assert.equal(result.usedCount, 0);
      assert.equal(result.enabled, true);
      assert.ok(result.createdAt);
    });

    it("normalizes invite code (trims whitespace)", async () => {
      const db = createMockDb();
      const store = new D1Store(db);

      const result = await store.createInviteCode({ code: "  HELLO  " });

      assert.equal(result.code, "HELLO");
    });

    it("updates existing invite code on conflict", async () => {
      const db = createMockDb();
      const store = new D1Store(db);

      await store.createInviteCode({ code: "DUP", maxUses: 10, enabled: true });
      const result = await store.createInviteCode({
        code: "DUP",
        maxUses: 200,
        enabled: false
      });

      assert.equal(result.code, "DUP");
      assert.equal(result.maxUses, 200);
      assert.equal(result.enabled, false);
    });
  });

  describe("getInviteCode", () => {
    it("returns null for non-existent code", async () => {
      const db = createMockDb();
      const store = new D1Store(db);

      const result = await store.getInviteCode("NOPE");

      assert.equal(result, null);
    });

    it("returns invite code record when found", async () => {
      const db = createMockDb();
      const store = new D1Store(db);
      await store.createInviteCode({ code: "FOUND", maxUses: 5 });

      const result = await store.getInviteCode("FOUND");

      assert.equal(result.code, "FOUND");
      assert.equal(result.maxUses, 5);
    });
  });

  describe("getUserByEmail", () => {
    it("returns null for non-existent user", async () => {
      const db = createMockDb();
      const store = new D1Store(db);

      const result = await store.getUserByEmail("nobody@example.com");

      assert.equal(result, null);
    });

    it("returns user record when found", async () => {
      const db = createMockDb();
      const store = new D1Store(db);
      await store.createInviteCode({ code: "INV", maxUses: 10 });
      await store.createUserWithInvite({
        email: "alice@example.com",
        displayName: "Alice W",
        inviteCode: "INV"
      });

      const result = await store.getUserByEmail("alice@example.com");

      assert.equal(result.email, "alice@example.com");
      assert.equal(result.displayName, "Alice W");
      assert.equal(result.inviteCode, "INV");
    });
  });

  describe("createUserWithInvite", () => {
    it("creates a new user and increments invite used count", async () => {
      const db = createMockDb();
      const store = new D1Store(db);
      await store.createInviteCode({ code: "JOIN", maxUses: 10 });

      const result = await store.createUserWithInvite({
        email: "bob@example.com",
        displayName: "Bob",
        inviteCode: "JOIN"
      });

      assert.equal(result.user.email, "bob@example.com");
      assert.equal(result.created, true);
      const invite = await store.getInviteCode("JOIN");
      assert.equal(invite.usedCount, 1);
    });

    it("returns existing user without creating a new one", async () => {
      const db = createMockDb();
      const store = new D1Store(db);
      await store.createInviteCode({ code: "JOIN", maxUses: 10 });
      await store.createUserWithInvite({
        email: "bob@example.com",
        displayName: "Bob",
        inviteCode: "JOIN"
      });

      const result = await store.createUserWithInvite({
        email: "bob@example.com",
        displayName: "Bob2",
        inviteCode: "JOIN"
      });

      assert.equal(result.user.email, "bob@example.com");
      assert.equal(result.created, false);
    });

    it("throws when invite code is invalid or exhausted", async () => {
      const db = createMockDb();
      const store = new D1Store(db);
      await store.createInviteCode({ code: "ONE", maxUses: 1 });
      await store.createUserWithInvite({
        email: "first@example.com",
        displayName: "First",
        inviteCode: "ONE"
      });

      await assert.rejects(
        () =>
          store.createUserWithInvite({
            email: "second@example.com",
            displayName: "Second",
            inviteCode: "ONE"
          }),
        /邀請碼無效或使用次數已達上限/
      );
    });

    it("throws when invite code is disabled", async () => {
      const db = createMockDb();
      const store = new D1Store(db);
      await store.createInviteCode({ code: "OFF", maxUses: 10, enabled: false });

      await assert.rejects(
        () =>
          store.createUserWithInvite({
            email: "user@example.com",
            displayName: "User",
            inviteCode: "OFF"
          }),
        /邀請碼無效或使用次數已達上限/
      );
    });

    it("uses default display name when none provided", async () => {
      const db = createMockDb();
      const store = new D1Store(db);
      await store.createInviteCode({ code: "JOIN", maxUses: 10 });

      const result = await store.createUserWithInvite({
        email: "noname@example.com",
        displayName: "",
        inviteCode: "JOIN"
      });

      assert.equal(result.user.displayName, DEFAULT_DISPLAY_NAME);
    });
  });

  describe("updateUserLogin", () => {
    it("updates last login timestamp and returns user", async () => {
      const db = createMockDb();
      const store = new D1Store(db);
      await store.createInviteCode({ code: "INV", maxUses: 10 });
      await store.createUserWithInvite({
        email: "user@example.com",
        displayName: "User",
        inviteCode: "INV"
      });

      const result = await store.updateUserLogin("user@example.com");

      assert.equal(result.email, "user@example.com");
      assert.ok(result.lastLoginAt);
    });

    it("returns null for non-existent user", async () => {
      const db = createMockDb();
      const store = new D1Store(db);

      const result = await store.updateUserLogin("ghost@example.com");

      assert.equal(result, null);
    });
  });

  describe("saveAuthorizationCode", () => {
    it("saves and returns the authorization code record", async () => {
      const db = createMockDb();
      const store = new D1Store(db);
      const record = {
        code: "auth-code-1",
        email: "user@example.com",
        clientId: "client-1",
        redirectUri: "https://example.com/callback",
        scope: "openid email",
        nonce: "nonce-1",
        codeChallenge: "challenge",
        codeChallengeMethod: "S256",
        expiresAt: "2026-12-31T00:00:00.000Z",
        createdAt: "2026-06-01T00:00:00.000Z"
      };

      const result = await store.saveAuthorizationCode(record);

      assert.equal(result.code, "auth-code-1");
      assert.equal(result.email, "user@example.com");
      assert.equal(result.clientId, "client-1");
      assert.equal(result.nonce, "nonce-1");
    });

    it("saves record with null optional fields", async () => {
      const db = createMockDb();
      const store = new D1Store(db);
      const record = {
        code: "auth-code-2",
        email: "user@example.com",
        clientId: "client-1",
        redirectUri: "https://example.com/callback",
        scope: "openid",
        nonce: null,
        codeChallenge: null,
        codeChallengeMethod: null,
        expiresAt: "2026-12-31T00:00:00.000Z",
        createdAt: "2026-06-01T00:00:00.000Z"
      };

      const result = await store.saveAuthorizationCode(record);

      assert.equal(result.nonce, null);
      assert.equal(result.codeChallenge, null);
    });
  });

  describe("consumeAuthorizationCode", () => {
    it("consumes an unused authorization code", async () => {
      const db = createMockDb();
      const store = new D1Store(db);
      await store.saveAuthorizationCode({
        code: "consume-me",
        email: "user@example.com",
        clientId: "client-1",
        redirectUri: "https://example.com/callback",
        scope: "openid email",
        nonce: "n1",
        codeChallenge: null,
        codeChallengeMethod: null,
        expiresAt: "2099-12-31T00:00:00.000Z",
        createdAt: "2026-06-01T00:00:00.000Z"
      });

      const result = await store.consumeAuthorizationCode("consume-me");

      assert.equal(result.code, "consume-me");
      assert.equal(result.email, "user@example.com");
      assert.ok(result.usedAt);
    });

    it("returns null for non-existent code", async () => {
      const db = createMockDb();
      const store = new D1Store(db);

      const result = await store.consumeAuthorizationCode("no-such-code");

      assert.equal(result, null);
    });

    it("returns null for already-consumed code", async () => {
      const db = createMockDb();
      const store = new D1Store(db);
      await store.saveAuthorizationCode({
        code: "used-once",
        email: "user@example.com",
        clientId: "client-1",
        redirectUri: "https://example.com/callback",
        scope: "openid",
        nonce: null,
        codeChallenge: null,
        codeChallengeMethod: null,
        expiresAt: "2099-12-31T00:00:00.000Z",
        createdAt: "2026-06-01T00:00:00.000Z"
      });
      await store.consumeAuthorizationCode("used-once");

      const result = await store.consumeAuthorizationCode("used-once");

      assert.equal(result, null);
    });
  });
});

// --- normalizeEmail tests ---

describe("normalizeEmail", () => {
  it("normalizes valid email to lowercase trimmed form", () => {
    assert.equal(normalizeEmail("  Alice@Example.COM  "), "alice@example.com");
  });

  it("throws for empty input", () => {
    assert.throws(() => normalizeEmail(""), /請輸入有效的電子郵件地址/);
    assert.throws(() => normalizeEmail(null), /請輸入有效的電子郵件地址/);
    assert.throws(() => normalizeEmail(undefined), /請輸入有效的電子郵件地址/);
  });

  it("throws for invalid email format", () => {
    assert.throws(() => normalizeEmail("not-an-email"), /請輸入有效的電子郵件地址/);
    assert.throws(() => normalizeEmail("missing@domain"), /請輸入有效的電子郵件地址/);
    assert.throws(() => normalizeEmail("@no-local.com"), /請輸入有效的電子郵件地址/);
  });

  it("throws for email with spaces", () => {
    assert.throws(
      () => normalizeEmail("has space@example.com"),
      /請輸入有效的電子郵件地址/
    );
  });
});

// --- normalizeInviteCode tests ---

describe("normalizeInviteCode", () => {
  it("trims whitespace from invite code", () => {
    assert.equal(normalizeInviteCode("  CODE  "), "CODE");
  });

  it("preserves case", () => {
    assert.equal(normalizeInviteCode("MyCode"), "MyCode");
  });

  it("throws for empty input", () => {
    assert.throws(() => normalizeInviteCode(""), /請輸入邀請碼/);
    assert.throws(() => normalizeInviteCode("   "), /請輸入邀請碼/);
    assert.throws(() => normalizeInviteCode(null), /請輸入邀請碼/);
    assert.throws(() => normalizeInviteCode(undefined), /請輸入邀請碼/);
  });
});

// --- MemoryStore additional edge-case tests ---

describe("MemoryStore edge cases", () => {
  it("consumeAuthorizationCode returns null for non-existent code", async () => {
    const store = new MemoryStore();

    const result = await store.consumeAuthorizationCode("nonexistent");

    assert.equal(result, null);
  });

  it("consumeAuthorizationCode returns null for already-consumed code", async () => {
    const store = new MemoryStore();
    await store.saveAuthorizationCode({
      code: "abc",
      email: "u@x.com",
      usedAt: null
    });
    await store.consumeAuthorizationCode("abc");

    const result = await store.consumeAuthorizationCode("abc");

    assert.equal(result, null);
  });

  it("updateUserLogin returns null for non-existent user", async () => {
    const store = new MemoryStore();

    const result = await store.updateUserLogin("ghost@example.com");

    assert.equal(result, null);
  });

  it("getInviteCode returns null for non-existent code", async () => {
    const store = new MemoryStore();

    const result = await store.getInviteCode("NOPE");

    assert.equal(result, null);
  });

  it("getUserByEmail returns null for non-existent user", async () => {
    const store = new MemoryStore();

    const result = await store.getUserByEmail("nobody@example.com");

    assert.equal(result, null);
  });
});
