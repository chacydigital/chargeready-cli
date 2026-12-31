import type { CheckResult, Finding } from "./types.js";

const MASK = "••••";

function maskToken(prefix: string, body: string): string {
  if (body.length <= 4) {
    return `${prefix}${MASK}`;
  }
  return `${prefix}${MASK}${body.slice(-4)}`;
}

// Prefixed API keys and secrets (Stripe live/test/restricted/publishable, webhook signing secrets).
const PREFIXED_KEY_RE =
  /\b(sk_live_|sk_test_|rk_live_|rk_test_|pk_live_|pk_test_|whsec_)([A-Za-z0-9_-]{4,})\b/g;

// JWT tokens (3 dot-separated segments starting with eyJ, including fake test JWTs like eyJ...FAKE.service_role).
const JWT_RE = /\b(eyJ[A-Za-z0-9_-]*)\.([A-Za-z0-9_-]*)\.([A-Za-z0-9_-]+)\b/g;

// GitHub personal access tokens if accidentally encountered in scanned text/errors.
const GH_TOKEN_RE = /\b(ghp_|gho_|github_pat_)([A-Za-z0-9_-]{4,})\b/g;

// Variable assignments whose name references SERVICE_ROLE (in case the value is not a JWT).
const SERVICE_ROLE_ASSIGN_RE =
  /(\b(?:[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*)\s*[:=]\s*["']?)([^\s"'`#,;)]+)/gi;

/**
 * Redacts secrets (Stripe keys, webhook secrets, JWTs, service_role values) from any output string.
 * Shows only prefix + mask + last 4 characters. Idempotent.
 */
export function redactSecrets(input: string): string {
  let out = input;

  out = out.replace(PREFIXED_KEY_RE, (_match, prefix: string, body: string) => {
    return maskToken(prefix, body);
  });

  out = out.replace(JWT_RE, (_match, _header: string, _payload: string, sig: string) => {
    if (sig.length <= 4) {
      return `eyJ${MASK}`;
    }
    return `eyJ${MASK}${sig.slice(-4)}`;
  });

  out = out.replace(GH_TOKEN_RE, (_match, prefix: string, body: string) => {
    return maskToken(prefix, body);
  });

  out = out.replace(
    SERVICE_ROLE_ASSIGN_RE,
    (match, lhs: string, value: string) => {
      if (value.includes(MASK)) {
        return match;
      }
      if (value.length <= 4) {
        return `${lhs}${MASK}`;
      }
      return `${lhs}${MASK}${value.slice(-4)}`;
    },
  );

  return out;
}

export function redactFinding(finding: Finding): Finding {
  const redacted: Finding = {
    checkId: finding.checkId,
    severity: finding.severity,
    title: redactSecrets(finding.title),
  };
  if (finding.file !== undefined) {
    redacted.file = redactSecrets(finding.file);
  }
  if (finding.line !== undefined) {
    redacted.line = finding.line;
  }
  if (finding.detail !== undefined) {
    redacted.detail = redactSecrets(finding.detail);
  }
  if (finding.impact !== undefined) {
    redacted.impact = redactSecrets(finding.impact);
  }
  if (finding.doc !== undefined) {
    redacted.doc = redactSecrets(finding.doc);
  }
  return redacted;
}

export function redactCheckResult(result: CheckResult): CheckResult {
  const redacted: CheckResult = {
    checkId: result.checkId,
    status: result.status,
    findings: result.findings.map(redactFinding),
  };
  if (result.skipReason !== undefined) {
    redacted.skipReason = redactSecrets(result.skipReason);
  }
  if (result.notes !== undefined) {
    redacted.notes = result.notes.map((note) => redactSecrets(note));
  }
  return redacted;
}
