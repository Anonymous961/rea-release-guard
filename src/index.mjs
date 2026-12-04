import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const COMMENT_MARKER = "<!-- rea-release-guard -->";
const MODEL_EXTENSIONS = new Set([
  ".gguf",
  ".safetensors",
  ".pt",
  ".pth",
  ".ckpt",
  ".pkl",
  ".pickle",
]);

const SEVERITY_RANK = { high: 3, medium: 2, low: 1, info: 0, none: 0 };

const RISKY_PICKLE_MODULES = new Set([
  "os",
  "posix",
  "nt",
  "subprocess",
  "sys",
  "builtins",
  "importlib",
  "runpy",
  "pty",
  "commands",
  "popen2",
  "shutil",
  "socket",
  "urllib",
  "http",
  "requests",
  "marshal",
  "types",
  "ctypes",
  "operator",
]);

/**
 * Determine which REA audit mode to run for a given target path.
 * @param {string} targetPath
 * @param {string} modeInput
 * @returns {"release-exposure" | "model-safety"}
 */
export function detectMode(targetPath, modeInput = "auto") {
  if (modeInput === "release-exposure" || modeInput === "model-safety") {
    return modeInput;
  }
  const ext = path.extname(targetPath).toLowerCase();
  return MODEL_EXTENSIONS.has(ext) ? "model-safety" : "release-exposure";
}

/**
 * Check whether an exposed severity meets the configured failure threshold.
 * @param {string | null | undefined} highestSeverity
 * @param {string} failOn
 * @returns {boolean}
 */
export function meetsFailThreshold(highestSeverity, failOn) {
  if (!failOn || failOn === "none" || !highestSeverity) return false;
  const threshold = SEVERITY_RANK[failOn] ?? 3;
  const actual = SEVERITY_RANK[highestSeverity] ?? 0;
  return actual >= threshold;
}

/**
 * Run the rea-agents CLI and return parsed JSON along with exit code.
 * @param {string[]} reaArgs
 * @param {string} reaVersion
 * @returns {{ exitCode: number, json: any, stderr: string }}
 */
export function runReaCli(reaArgs, reaVersion = "latest") {
  const pkg = reaVersion === "latest" ? "rea-agents@latest" : `rea-agents@${reaVersion}`;
  const res = spawnSync("npx", ["-y", pkg, ...reaArgs], {
    encoding: "utf8",
    maxBuffer: 50 * 1024 * 1024,
  });

  if (res.error) {
    throw new Error(`Failed to invoke npx ${pkg}: ${res.error.message}`);
  }

  const exitCode = res.status ?? 1;
  const stdout = (res.stdout || "").trim();
  const stderr = (res.stderr || "").trim();

  if (!stdout) {
    throw new Error(
      `REA exited with code ${exitCode} and produced no JSON output.${stderr ? `\n${stderr}` : ""}`,
    );
  }

  let parsed;
  try {
    parsed = JSON.parse(stdout);
  } catch (err) {
    throw new Error(
      `Failed to parse REA JSON output (exit ${exitCode}): ${err.message}\n${stdout.slice(0, 500)}`,
    );
  }

  return { exitCode, json: parsed, stderr };
}

/**
 * Unwrap REA's CLI JSON envelope (handles Evidence `normalized_result`, `{ result }`, or raw report).
 * @param {any} payload
 * @returns {any}
 */
export function unwrapReaReport(payload) {
  if (payload && typeof payload === "object") {
    if ("normalized_result" in payload && payload.normalized_result) {
      return payload.normalized_result;
    }
    if ("result" in payload && payload.result) {
      return payload.result;
    }
  }
  return payload;
}

/**
 * Normalize an `inspect-model-artifact` report into release-exposure check format.
 * @param {any} modelReport
 * @param {string} targetPath
 * @returns {any}
 */
export function normalizeModelSafetyReport(modelReport, targetPath) {
  const checks = [];
  const pickleRefs = Array.isArray(modelReport?.pickle_references)
    ? modelReport.pickle_references
    : [];

  const riskyRefs = pickleRefs.filter((ref) => {
    const mod = String(ref?.module || "").split(".")[0];
    const name = String(ref?.name || "");
    return (
      RISKY_PICKLE_MODULES.has(mod) ||
      ["eval", "exec", "getattr", "__import__", "system", "popen"].includes(name)
    );
  });

  if (pickleRefs.length > 0 || modelReport?.format === "pytorch" || modelReport?.format === "pickle") {
    checks.push({
      id: "model.pickle_code_execution",
      status: riskyRefs.length > 0 ? "exposed" : "not_observed",
      severity: riskyRefs.length > 0 ? "high" : null,
      observation:
        riskyRefs.length > 0
          ? `Found ${riskyRefs.length} risky pickle global reference(s): ${riskyRefs
              .slice(0, 5)
              .map((r) => `${r.module}.${r.name}`)
              .join(", ")}`
          : `Inspected ${pickleRefs.length} pickle reference(s); no high-risk execution globals observed.`,
      remediation:
        "Convert checkpoints to safetensors or GGUF before distribution, and avoid shipping untrusted pickle streams.",
    });
  } else {
    checks.push({
      id: "model.safe_container_format",
      status: "not_observed",
      severity: null,
      observation: `Detected format '${modelReport?.format ?? "unknown"}' without executable pickle streams.`,
      remediation: "Continue using non-executable tensor formats such as safetensors or GGUF.",
    });
  }

  const exposed = checks.filter((c) => c.status === "exposed");
  const highest = exposed.reduce((acc, c) => {
    if (!acc) return c.severity;
    return (SEVERITY_RANK[c.severity] ?? 0) > (SEVERITY_RANK[acc] ?? 0) ? c.severity : acc;
  }, null);

  return {
    target: {
      selected_path: modelReport?.artifact?.path ?? targetPath,
      kind: "file",
      format: modelReport?.format ?? "model",
      sha256: modelReport?.artifact?.sha256 ?? null,
    },
    checks,
    summary: {
      by_status: {
        exposed: exposed.length,
        not_observed: checks.filter((c) => c.status === "not_observed").length,
        unknown: 0,
        not_assessed: 0,
      },
      by_severity: {
        high: exposed.filter((c) => c.severity === "high").length,
        medium: exposed.filter((c) => c.severity === "medium").length,
        low: exposed.filter((c) => c.severity === "low").length,
        info: 0,
      },
      highest_exposed_severity: highest,
      no_exposure_observed_in_assessed_checks: exposed.length === 0,
    },
    limitations: Array.isArray(modelReport?.limitations)
      ? modelReport.limitations
      : ["Static header and pickle walk only; weights were not loaded or executed."],
  };
}

/**
 * Format a normalized report as GitHub-flavored Markdown.
 * @param {any} report
 * @param {string} mode
 * @returns {string}
 */
export function formatMarkdownReport(report, mode) {
  const checks = Array.isArray(report?.checks) ? report.checks : [];
  const exposed = checks.filter((c) => c.status === "exposed");
  const highest = report?.summary?.highest_exposed_severity ?? "none";
  const badge =
    exposed.length === 0
      ? "✅ No exposures observed"
      : `🚨 ${exposed.length} exposure(s) found (highest: \`${highest}\`)`;

  const lines = [
    COMMENT_MARKER,
    `## 🛡️ REA Release Guard (${mode})`,
    "",
    `**Status:** ${badge}`,
    `**Target:** \`${report?.target?.selected_path ?? "unknown"}\` (${report?.target?.format ?? "unknown"})`,
    "",
  ];

  if (exposed.length > 0) {
    lines.push("### Exposed Findings", "");
    lines.push("| Severity | Check | Observation | Remediation |");
    lines.push("| --- | --- | --- | --- |");
    for (const c of exposed) {
      const sev = `\`${c.severity ?? "info"}\``;
      const obs = summarizeObservation(c.observation);
      const rem = String(c.remediation || "").replaceAll("|", "\\|");
      lines.push(`| ${sev} | \`${c.id}\` | ${obs} | ${rem} |`);
    }
    lines.push("");
  }

  const byStatus = report?.summary?.by_status ?? {};
  lines.push(
    `**Summary:** ${byStatus.exposed ?? exposed.length} exposed · ${byStatus.not_observed ?? 0} not observed · ${byStatus.unknown ?? 0} unknown · ${byStatus.not_assessed ?? 0} not assessed`,
    "",
  );

  const limitations = Array.isArray(report?.limitations) ? report.limitations : [];
  if (limitations.length > 0) {
    lines.push("<details><summary>Coverage & Limitations</summary>", "");
    for (const lim of limitations.slice(0, 6)) {
      lines.push(`- ${lim}`);
    }
    lines.push("", "</details>");
  }

  return lines.join("\n");
}

function summarizeObservation(obs) {
  if (obs == null) return "";
  if (typeof obs === "string") return obs.replaceAll("|", "\\|").slice(0, 220);
  if (typeof obs === "object" && Array.isArray(obs.samples) && obs.samples.length > 0) {
    const samples = obs.samples.slice(0, 3).join(", ");
    return samples.replaceAll("|", "\\|").slice(0, 220);
  }
  const text = JSON.stringify(obs);
  return text.replaceAll("|", "\\|").slice(0, 220);
}

/**
 * Convert exposed checks into a SARIF v2.1.0 document for GitHub Code Scanning.
 * @param {any} report
 * @returns {any}
 */
export function buildSarifReport(report) {
  const checks = Array.isArray(report?.checks) ? report.checks : [];
  const exposed = checks.filter((c) => c.status === "exposed");
  const targetUri = path.basename(report?.target?.selected_path || "artifact");

  const rulesMap = new Map();
  const results = [];

  for (const check of exposed) {
    const level =
      check.severity === "high"
        ? "error"
        : check.severity === "medium"
          ? "warning"
          : "note";

    if (!rulesMap.has(check.id)) {
      rulesMap.set(check.id, {
        id: check.id,
        shortDescription: { text: `REA Release Guard: ${check.id}` },
        help: { text: check.remediation || "Review and remediate the exposed artifact." },
        properties: { tags: ["security", "release-guard"] },
      });
    }

    results.push({
      ruleId: check.id,
      level,
      message: {
        text: `${summarizeObservation(check.observation)} — ${check.remediation || ""}`.trim(),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: targetUri },
          },
        },
      ],
    });
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "REA Release Guard",
            informationUri: "https://github.com/morluto/rea",
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };
}

/**
 * Create or update the PR summary comment via GitHub REST API.
 * @param {{ token: string, repository: string, prNumber: number, body: string }} opts
 */
export async function upsertPrComment({ token, repository, prNumber, body }) {
  const baseUrl = `https://api.github.com/repos/${repository}/issues/${prNumber}/comments`;
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "Content-Type": "application/json",
  };

  const listRes = await fetch(`${baseUrl}?per_page=100`, { headers });
  if (!listRes.ok) {
    throw new Error(`Failed to list PR comments: ${listRes.status} ${listRes.statusText}`);
  }
  const comments = await listRes.json();
  const existing = Array.isArray(comments)
    ? comments.find((c) => typeof c?.body === "string" && c.body.includes(COMMENT_MARKER))
    : undefined;

  if (existing) {
    const patchRes = await fetch(
      `https://api.github.com/repos/${repository}/issues/comments/${existing.id}`,
      { method: "PATCH", headers, body: JSON.stringify({ body }) },
    );
    if (!patchRes.ok) {
      throw new Error(`Failed to update PR comment: ${patchRes.status} ${patchRes.statusText}`);
    }
    return;
  }

  const postRes = await fetch(baseUrl, {
    method: "POST",
    headers,
    body: JSON.stringify({ body }),
  });
  if (!postRes.ok) {
    throw new Error(`Failed to create PR comment: ${postRes.status} ${postRes.statusText}`);
  }
}

function getPrNumberFromEvent(eventPath) {
  if (!eventPath || !fs.existsSync(eventPath)) return null;
  try {
    const evt = JSON.parse(fs.readFileSync(eventPath, "utf8"));
    return evt?.pull_request?.number ?? evt?.issue?.number ?? null;
  } catch {
    return null;
  }
}

function setGitHubOutput(name, value) {
  const outputPath = process.env.GITHUB_OUTPUT;
  if (!outputPath) return;
  fs.appendFileSync(outputPath, `${name}=${String(value)}\n`);
}

async function main() {
  const target = process.env.INPUT_TARGET;
  if (!target) {
    throw new Error("INPUT_TARGET is required.");
  }

  const mode = detectMode(target, process.env.INPUT_MODE || "auto");
  const failOn = (process.env.INPUT_FAIL_ON || "high").toLowerCase();
  const reaVersion = process.env.INPUT_REA_VERSION || "latest";
  const commentPr = (process.env.INPUT_COMMENT_PR || "true").toLowerCase() === "true";
  const sarifOutput = process.env.INPUT_SARIF_OUTPUT || "";

  let report;
  if (mode === "model-safety") {
    const { exitCode, json } = runReaCli(["inspect-model-artifact", target, "--json"], reaVersion);
    if (exitCode !== 0) {
      throw new Error(`REA inspect-model-artifact failed with exit code ${exitCode}.`);
    }
    report = normalizeModelSafetyReport(unwrapReaReport(json), target);
  } else {
    const args = ["audit-release-exposure", target, "--json"];
    if (failOn !== "none") {
      args.push("--fail_on", failOn);
    }
    const { exitCode, json } = runReaCli(args, reaVersion);
    if (exitCode !== 0 && exitCode !== 3) {
      throw new Error(`REA audit-release-exposure failed with exit code ${exitCode}.`);
    }
    report = unwrapReaReport(json);
  }

  const outDir = path.resolve(process.env.RUNNER_TEMP || "/tmp", "rea-release-guard");
  fs.mkdirSync(outDir, { recursive: true });
  const reportJsonPath = path.join(outDir, "report.json");
  const reportMdPath = path.join(outDir, "report.md");

  const markdown = formatMarkdownReport(report, mode);
  fs.writeFileSync(reportJsonPath, JSON.stringify(report, null, 2));
  fs.writeFileSync(reportMdPath, markdown);

  if (sarifOutput) {
    fs.mkdirSync(path.dirname(path.resolve(sarifOutput)), { recursive: true });
    fs.writeFileSync(sarifOutput, JSON.stringify(buildSarifReport(report), null, 2));
  }

  const exposedCount = report?.summary?.by_status?.exposed ?? 0;
  const highestSeverity = report?.summary?.highest_exposed_severity ?? "none";

  setGitHubOutput("exposed-count", exposedCount);
  setGitHubOutput("highest-severity", highestSeverity);
  setGitHubOutput("report-json", reportJsonPath);
  setGitHubOutput("report-markdown", reportMdPath);

  if (process.env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${markdown}\n`);
  }

  if (commentPr && process.env.GITHUB_TOKEN && process.env.GITHUB_REPOSITORY) {
    const prNumber = getPrNumberFromEvent(process.env.GITHUB_EVENT_PATH);
    if (prNumber) {
      await upsertPrComment({
        token: process.env.GITHUB_TOKEN,
        repository: process.env.GITHUB_REPOSITORY,
        prNumber,
        body: markdown,
      });
    }
  }

  console.log(markdown);

  if (meetsFailThreshold(highestSeverity, failOn)) {
    console.error(
      `\nREA Release Guard failed: exposed severity '${highestSeverity}' meets threshold '${failOn}'.`,
    );
    process.exit(3);
  }
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectRun) {
  main().catch((err) => {
    console.error(`REA Release Guard error: ${err.message}`);
    process.exit(1);
  });
}
