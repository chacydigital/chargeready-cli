import { redactSecrets } from "../redactor.js";
import type { RunReport } from "../types.js";

export function formatJson(report: RunReport): string {
  return redactSecrets(JSON.stringify(report, null, 2)) + "\n";
}
