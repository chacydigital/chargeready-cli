import { redactCheckResult, redactSecrets } from "./redactor.js";
import {
  SEVERITY_RANK,
  meetsThreshold,
  type CheckContext,
  type CheckPlugin,
  type CheckResult,
  type Finding,
  type RunReport,
  type Severity,
} from "./types.js";

export interface RunOptions {
  version: string;
  target: string;
  ctx: CheckContext;
  threshold: Severity;
  only?: string[];
  skip?: string[];
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;

    const idDiff = a.checkId.localeCompare(b.checkId);
    if (idDiff !== 0) return idDiff;

    const fileDiff = (a.file ?? "").localeCompare(b.file ?? "");
    if (fileDiff !== 0) return fileDiff;

    return (a.line ?? 0) - (b.line ?? 0);
  });
}

export async function runChecks(
  plugins: readonly CheckPlugin[],
  options: RunOptions,
): Promise<RunReport> {
  const onlySet = options.only ? new Set(options.only.map((s) => s.toUpperCase())) : null;
  const skipSet = options.skip ? new Set(options.skip.map((s) => s.toUpperCase())) : null;

  const selected = plugins.filter((plugin) => {
    const id = plugin.id.toUpperCase();
    if (onlySet && !onlySet.has(id)) return false;
    if (skipSet && skipSet.has(id)) return false;
    return true;
  });

  const results: CheckResult[] = [];

  for (const plugin of selected) {
    try {
      const rawResult = await plugin.run(options.ctx);
      results.push(redactCheckResult(rawResult));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      results.push(
        redactCheckResult({
          checkId: plugin.id,
          status: "fail",
          findings: [
            {
              checkId: plugin.id,
              severity: "high",
              title: `${plugin.title} failed to run`,
              detail: msg,
            },
          ],
        }),
      );
    }
  }

  const allFindings = sortFindings(results.flatMap((r) => r.findings));

  const countsBySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const f of allFindings) {
    countsBySeverity[f.severity]++;
  }

  const passed = results.filter((r) => r.status === "pass").length;
  const failed = results.filter((r) => r.status === "fail").length;
  const skipped = results.filter((r) => r.status === "skip").length;

  const shouldFail = allFindings.some((f) => meetsThreshold(f.severity, options.threshold));

  return {
    version: options.version,
    target: redactSecrets(options.target),
    results,
    findings: allFindings,
    summary: {
      totalChecks: results.length,
      passed,
      failed,
      skipped,
      countsBySeverity,
      exitCode: shouldFail ? 1 : 0,
      threshold: options.threshold,
    },
  };
}
