import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildSarifReport,
  detectMode,
  formatMarkdownReport,
  meetsFailThreshold,
  normalizeModelSafetyReport,
} from "./index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENTRY_PATH = path.resolve(__dirname, "index.mjs");

test("detectMode resolves model extensions and fallback", () => {
  assert.equal(detectMode("./weights/model.gguf", "auto"), "model-safety");
  assert.equal(detectMode("./weights/model.safetensors", "auto"), "model-safety");
  assert.equal(detectMode("./weights/checkpoint.pt", "auto"), "model-safety");
  assert.equal(detectMode("./dist/MyApp.app", "auto"), "release-exposure");
  assert.equal(detectMode("./dist/MyApp.app", "model-safety"), "model-safety");
});

test("meetsFailThreshold evaluates severity levels accurately", () => {
  assert.equal(meetsFailThreshold("high", "high"), true);
  assert.equal(meetsFailThreshold("medium", "high"), false);
  assert.equal(meetsFailThreshold("medium", "medium"), true);
  assert.equal(meetsFailThreshold("low", "medium"), false);
  assert.equal(meetsFailThreshold("low", "low"), true);
  assert.equal(meetsFailThreshold("high", "none"), false);
  assert.equal(meetsFailThreshold(null, "low"), false);
});

test("normalizeModelSafetyReport flags risky pickle references", () => {
  const normalized = normalizeModelSafetyReport(
    {
      format: "pytorch",
      artifact: { path: "/tmp/evil.pt", sha256: "abc" },
      pickle_references: [
        { module: "os", name: "system" },
        { module: "torch._utils", name: "_rebuild_tensor_v2" },
      ],
    },
    "/tmp/evil.pt",
  );

  assert.equal(normalized.summary.by_status.exposed, 1);
  assert.equal(normalized.summary.highest_exposed_severity, "high");
  assert.match(normalized.checks[0].observation, /os\.system/);
});

test("formatMarkdownReport and buildSarifReport render exposed checks", () => {
  const sampleReport = {
    target: { selected_path: "/tmp/dist", kind: "directory", format: "directory" },
    checks: [
      {
        id: "javascript.source_map_sources",
        status: "exposed",
        severity: "high",
        observation: { count: 1, sample_paths: ["app.js.map"] },
        remediation: "Strip source maps before shipping.",
      },
      {
        id: "text.credential_markers",
        status: "not_observed",
        severity: null,
        observation: "No markers found.",
        remediation: "Remove secrets.",
      },
    ],
    summary: {
      by_status: { exposed: 1, not_observed: 1, unknown: 0, not_assessed: 0 },
      by_severity: { high: 1, medium: 0, low: 0, info: 0 },
      highest_exposed_severity: "high",
      no_exposure_observed_in_assessed_checks: false,
    },
    limitations: ["Static scan only."],
  };

  const md = formatMarkdownReport(sampleReport, "release-exposure");
  assert.match(md, /<!-- rea-release-guard -->/);
  assert.match(md, /javascript\.source_map_sources/);
  assert.match(md, /1 exposed/);

  const sarif = buildSarifReport(sampleReport);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].results[0].level, "error");
  assert.equal(sarif.runs[0].results[0].ruleId, "javascript.source_map_sources");
});

test("end-to-end audit detects leaked source map with sourcesContent and writes SARIF", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "rea-guard-e2e-"));
  const appDir = path.join(tmpDir, "app");
  const sarifPath = path.join(tmpDir, "results.sarif");
  const outputFile = path.join(tmpDir, "github_output.txt");
  fs.mkdirSync(appDir, { recursive: true });
  fs.writeFileSync(outputFile, "");

  fs.writeFileSync(
    path.join(appDir, "app.js"),
    "console.log('hello');\n//# sourceMappingURL=app.js.map\n",
  );
  fs.writeFileSync(
    path.join(appDir, "app.js.map"),
    JSON.stringify({
      version: 3,
      sources: ["src/secret.ts"],
      sourcesContent: ["export const internalLogic = 42;"],
      mappings: "AAAA",
    }),
  );

  try {
    const res = spawnSync("node", [ENTRY_PATH], {
      encoding: "utf8",
      env: {
        ...process.env,
        INPUT_TARGET: appDir,
        INPUT_MODE: "release-exposure",
        INPUT_FAIL_ON: "high",
        INPUT_COMMENT_PR: "false",
        INPUT_SARIF_OUTPUT: sarifPath,
        GITHUB_OUTPUT: outputFile,
        RUNNER_TEMP: tmpDir,
      },
    });

    assert.equal(res.status, 3, `Expected exit 3, got ${res.status}. stderr:\n${res.stderr}`);
    assert.match(res.stdout, /javascript\.source_map_sources/);

    const sarif = JSON.parse(fs.readFileSync(sarifPath, "utf8"));
    assert.ok(sarif.runs[0].results.some((r) => r.ruleId === "javascript.source_map_sources"));

    const outputs = fs.readFileSync(outputFile, "utf8");
    assert.match(outputs, /highest-severity=high/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
