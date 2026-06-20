import { strict as assert } from "node:assert";
import { readFile, rm } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { describe, it } from "node:test";

import {
  DEFAULT_CONFIG_PATH,
  createWranglerConfig,
  validateDeployEnv,
  writeWranglerConfig
} from "../scripts/create-wrangler-config.js";

describe("臨時 Wrangler 設定生成", () => {
  it("缺少 D1 database id 時會拒絕生成部署設定", () => {
    assert.throws(
      () => validateDeployEnv({}),
      /缺少必要構建環境變數：D1_DATABASE_ID/
    );
  });

  it("會生成不包含 runtime vars 的 D1 部署設定", () => {
    const config = createWranglerConfig({
      D1_DATABASE_ID: "11111111-2222-3333-4444-555555555555",
      D1_DATABASE_NAME: "openai_oidc_sso",
      WORKER_NAME: "sso"
    });

    assert.match(config, /keep_vars = true/);
    assert.match(config, /\[\[d1_databases\]\]/);
    assert.match(config, /binding = "DB"/);
    assert.match(config, /database_id = "11111111-2222-3333-4444-555555555555"/);
    assert.doesNotMatch(config, /\[vars\]/);
    assert.doesNotMatch(config, /ISSUER/);
  });

  it("部署指令會使用專案根目錄的臨時 Wrangler 設定", async () => {
    const packageJson = JSON.parse(
      await readFile(new URL("../package.json", import.meta.url), "utf8")
    );

    assert.equal(DEFAULT_CONFIG_PATH, "wrangler.deploy.toml");
    assert.equal(
      packageJson.scripts.deploy,
      `npm run deploy:config && wrangler deploy --config ${DEFAULT_CONFIG_PATH}`
    );
    assert.equal(
      packageJson.scripts["deploy:version"],
      `npm run deploy:config && wrangler versions upload --config ${DEFAULT_CONFIG_PATH}`
    );
  });

  it("uses default values when WORKER_NAME and D1_DATABASE_NAME are not set", () => {
    const config = createWranglerConfig({
      D1_DATABASE_ID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    });

    assert.match(config, /name = "sso"/);
    assert.match(config, /database_name = "openai_oidc_sso"/);
    assert.match(config, /database_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"/);
  });

  it("uses custom WORKER_NAME and D1_DATABASE_NAME when provided", () => {
    const config = createWranglerConfig({
      D1_DATABASE_ID: "id-123",
      D1_DATABASE_NAME: "custom_db",
      WORKER_NAME: "my-worker"
    });

    assert.match(config, /name = "my-worker"/);
    assert.match(config, /database_name = "custom_db"/);
  });

  it("validateDeployEnv trims whitespace from D1_DATABASE_ID", () => {
    const result = validateDeployEnv({ D1_DATABASE_ID: "  abc-123  " });

    assert.equal(result.databaseId, "abc-123");
  });

  it("validateDeployEnv rejects empty string D1_DATABASE_ID", () => {
    assert.throws(
      () => validateDeployEnv({ D1_DATABASE_ID: "   " }),
      /D1_DATABASE_ID/
    );
  });
});

describe("writeWranglerConfig", () => {
  it("writes config to specified output path", async () => {
    const outputPath = join(tmpdir(), `wrangler-test-${Date.now()}.toml`);
    try {
      const result = await writeWranglerConfig({
        env: { D1_DATABASE_ID: "test-db-id" },
        outputPath
      });

      assert.equal(result, outputPath);
      const content = await readFile(outputPath, "utf8");
      assert.match(content, /database_id = "test-db-id"/);
      assert.match(content, /keep_vars = true/);
    } finally {
      await rm(outputPath, { force: true });
    }
  });

  it("creates parent directories if they do not exist", async () => {
    const outputPath = join(
      tmpdir(),
      `wrangler-nested-${Date.now()}`,
      "sub",
      "config.toml"
    );
    try {
      await writeWranglerConfig({
        env: { D1_DATABASE_ID: "nested-db" },
        outputPath
      });

      assert.ok(existsSync(outputPath));
      const content = await readFile(outputPath, "utf8");
      assert.match(content, /database_id = "nested-db"/);
    } finally {
      await rm(join(tmpdir(), `wrangler-nested-${Date.now()}`), {
        recursive: true,
        force: true
      });
    }
  });
});
