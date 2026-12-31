export type Severity = "critical" | "high" | "medium" | "low";
export type Status = "pass" | "fail" | "skip";

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export const SEVERITY_VALUES: readonly Severity[] = [
  "critical",
  "high",
  "medium",
  "low",
];

export function isSeverity(value: string): value is Severity {
  return (SEVERITY_VALUES as readonly string[]).includes(value);
}

export function meetsThreshold(severity: Severity, threshold: Severity): boolean {
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];
}

export interface Finding {
  checkId: string;
  severity: Severity;
  title: string;
  file?: string;
  line?: number;
  detail?: string;
  impact?: string;
  doc?: string;
}

export interface CheckResult {
  checkId: string;
  status: Status;
  findings: Finding[];
  skipReason?: string;
  /** Informational notes that do not change pass/fail by themselves. */
  notes?: string[];
}

export type FetchLike = (
  input: string | URL,
  init?: RequestInit,
) => Promise<Response>;

export interface CheckContext {
  dir: string;
  domain?: string;
  fetch?: FetchLike;
}

export interface CheckPlugin {
  id: string;
  title: string;
  tier: "free" | "pro";
  run(ctx: CheckContext): Promise<CheckResult>;
}

export interface RunSummary {
  totalChecks: number;
  passed: number;
  failed: number;
  skipped: number;
  countsBySeverity: Record<Severity, number>;
  exitCode: 0 | 1;
  threshold: Severity;
}

export interface RunReport {
  version: string;
  target: string;
  results: CheckResult[];
  findings: Finding[];
  summary: RunSummary;
}
