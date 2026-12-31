#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { CliUsageError, USAGE_TEXT, parseArgs } from "./args.js";
import { FREE_CHECKS } from "./checks/index.js";
import { formatJson } from "./formatters/json.js";
import { formatTerminal } from "./formatters/terminal.js";
import { redactSecrets } from "./redactor.js";
import { runChecks } from "./runner.js";
import type { CheckContext } from "./types.js";

const VERSION = "1.0.0";

async function main(): Promise<number> {
  const knownIds = new Set(FREE_CHECKS.map((c) => c.id));
  const titlesById = new Map(FREE_CHECKS.map((c) => [c.id, c.title]));

  let parsed;
  try {
    parsed = parseArgs(process.argv.slice(2), knownIds);
  } catch (err) {
    if (err instanceof CliUsageError) {
      process.stderr.write(`Error: ${redactSecrets(err.message)}\n\n${USAGE_TEXT}`);
      return 2;
    }
    throw err;
  }

  if (parsed.mode === "help") {
    process.stdout.write(USAGE_TEXT);
    return 0;
  }

  if (parsed.mode === "version") {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }

  const targetDir = path.resolve(parsed.dir);
  let stat: fs.Stats;
  try {
    stat = fs.statSync(targetDir);
  } catch {
    process.stderr.write(`Error: Target directory not found: ${redactSecrets(parsed.dir)}\n`);
    return 2;
  }
  if (!stat.isDirectory()) {
    process.stderr.write(`Error: Target path is not a directory: ${redactSecrets(parsed.dir)}\n`);
    return 2;
  }

  const ctx: CheckContext = { dir: targetDir };
  if (parsed.domain !== undefined) {
    ctx.domain = parsed.domain;
  }

  const report = await runChecks(FREE_CHECKS, {
    version: VERSION,
    target: parsed.dir,
    ctx,
    threshold: parsed.failOn,
    ...(parsed.only !== undefined ? { only: parsed.only } : {}),
    ...(parsed.skip !== undefined ? { skip: parsed.skip } : {}),
  });

  const useColor =
    !parsed.noColor &&
    !process.env["NO_COLOR"] &&
    Boolean(process.stdout.isTTY);

  if (parsed.format === "json") {
    process.stdout.write(formatJson(report));
  } else {
    process.stdout.write(formatTerminal(report, titlesById, useColor));
  }

  return report.summary.exitCode;
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (err: unknown) => {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Fatal error: ${redactSecrets(msg)}\n`);
    process.exitCode = 2;
  },
);
