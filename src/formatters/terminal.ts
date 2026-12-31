import { redactSecrets } from "../redactor.js";
import type { CheckResult, Finding, RunReport, Severity } from "../types.js";

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  yellow: "\x1b[33m",
  green: "\x1b[32m",
  cyan: "\x1b[36m",
  magenta: "\x1b[35m",
};

function colorize(enabled: boolean, code: string, text: string): string {
  return enabled ? `${code}${text}${ANSI.reset}` : text;
}

function severityBadge(enabled: boolean, severity: Severity): string {
  const label = `[${severity.toUpperCase()}]`.padEnd(10);
  switch (severity) {
    case "critical":
      return colorize(enabled, `${ANSI.bold}${ANSI.red}`, label);
    case "high":
      return colorize(enabled, ANSI.red, label);
    case "medium":
      return colorize(enabled, ANSI.yellow, label);
    case "low":
      return colorize(enabled, ANSI.cyan, label);
  }
}

function formatFinding(enabled: boolean, finding: Finding): string[] {
  const lines: string[] = [];
  const failTag = colorize(enabled, `${ANSI.bold}${ANSI.red}`, "FAIL");
  const sev = severityBadge(enabled, finding.severity);
  lines.push(`  ${failTag}  ${sev} ${finding.checkId}  ${finding.title}`);

  if (finding.file) {
    const loc = finding.line ? `${finding.file}:${finding.line}` : finding.file;
    const suffix = finding.detail ? ` (${finding.detail})` : "";
    lines.push(`        File: ${loc}${suffix}`);
  } else if (finding.detail) {
    lines.push(`        Detail: ${finding.detail}`);
  }

  if (finding.impact) {
    lines.push(`        Impact: ${finding.impact}`);
  }
  if (finding.doc) {
    lines.push(`        Doc: ${finding.doc}`);
  }
  return lines;
}

function formatNonFail(enabled: boolean, result: CheckResult, title: string): string {
  if (result.status === "pass") {
    const tag = colorize(enabled, ANSI.green, "PASS");
    const badge = colorize(enabled, ANSI.dim, "[OK]      ");
    const lines = [`  ${tag}  ${badge} ${result.checkId}  ${title}`];
    for (const note of result.notes ?? []) {
      lines.push(`        INFO: ${note}`);
    }
    return lines.join("\n");
  }
  const tag = colorize(enabled, ANSI.cyan, "SKIP");
  const badge = colorize(enabled, ANSI.dim, "[INFO]    ");
  const reason = result.skipReason ?? "Skipped";
  return `  ${tag}  ${badge} ${result.checkId}  ${reason}`;
}

export interface TerminalFormatOptions {
  showProTip?: boolean;
}

export function formatTerminal(
  report: RunReport,
  titlesById: ReadonlyMap<string, string>,
  useColor: boolean,
  options: TerminalFormatOptions = {},
): string {
  const showProTip = options.showProTip ?? true;
  const lines: string[] = [];
  lines.push(
    colorize(
      useColor,
      ANSI.bold,
      `ChargeReady v${report.version} — Pre-Live Cutover Check (local-first, zero telemetry)`,
    ),
  );
  lines.push(`Target: ${report.target}`);
  lines.push("");

  for (const finding of report.findings) {
    lines.push(...formatFinding(useColor, finding));
    lines.push("");
  }

  for (const result of report.results) {
    if (result.status !== "fail") {
      const title = titlesById.get(result.checkId) ?? result.checkId;
      lines.push(formatNonFail(useColor, result, title));
    }
  }

  lines.push("");

  const { countsBySeverity, failed, passed, skipped, exitCode } = report.summary;
  const sevParts: string[] = [];
  if (countsBySeverity.critical > 0) sevParts.push(`${countsBySeverity.critical} critical`);
  if (countsBySeverity.high > 0) sevParts.push(`${countsBySeverity.high} high`);
  if (countsBySeverity.medium > 0) sevParts.push(`${countsBySeverity.medium} medium`);
  if (countsBySeverity.low > 0) sevParts.push(`${countsBySeverity.low} low`);
  const sevDetail = sevParts.length > 0 ? ` (${sevParts.join(", ")})` : "";

  lines.push(
    `Summary: ${failed} failed${sevDetail}, ${passed} passed, ${skipped} skipped — Exit code ${exitCode}`,
  );
  if (showProTip) {
    lines.push(
      "Tip: Run ChargeReady Pro for live 2-user RLS isolation, Stripe test<->live parity, and tailored fix prompts.",
    );
  }

  return redactSecrets(lines.join("\n")) + "\n";
}
