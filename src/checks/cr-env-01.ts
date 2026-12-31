import path from "node:path";
import { findLineNumber, readTextFile, walkFiles } from "../fs-utils.js";
import { redactSecrets } from "../redactor.js";
import type { CheckContext, CheckPlugin, CheckResult, Finding } from "../types.js";

const CLIENT_PREFIX_RE = /^(VITE_|NEXT_PUBLIC_|PUBLIC_|REACT_APP_|NUXT_PUBLIC_|EXPO_PUBLIC_)/i;
const SERVICE_ROLE_NAME_RE = /SERVICE_ROLE/i;
const ENV_LINE_RE = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/;

const SECRET_KEY_PATTERNS: ReadonlyArray<{ re: RegExp; label: string }> = [
  { re: /\bsk_live_[A-Za-z0-9_-]{4,}\b/g, label: "Live Stripe secret key (sk_live_)" },
  { re: /\brk_live_[A-Za-z0-9_-]{4,}\b/g, label: "Live Stripe restricted key (rk_live_)" },
  { re: /\bwhsec_[A-Za-z0-9_-]{4,}\b/g, label: "Stripe webhook signing secret (whsec_)" },
];

const TEST_PROD_KEY_PATTERNS: ReadonlyArray<{ re: RegExp; label: string }> = [
  { re: /\bpk_test_[A-Za-z0-9_-]{4,}\b/g, label: "Test Stripe publishable key (pk_test_)" },
  { re: /\bprice_test_[A-Za-z0-9_-]{4,}\b/g, label: "Test Stripe price ID (price_test_)" },
];

const JWT_TOKEN_RE = /\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\b/g;

const SOURCE_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".json",
  ".html",
  ".toml",
  ".yaml",
  ".yml",
]);

function isEnvFile(relPath: string): boolean {
  const base = path.posix.basename(relPath);
  return base === ".env" || base.startsWith(".env.");
}

function isProdEnvFile(relPath: string): boolean {
  const base = path.posix.basename(relPath).toLowerCase();
  return base === ".env.production" || base === ".env.prod" || base.includes(".production.");
}

function isClientSourceFile(relPath: string): boolean {
  if (!(relPath.startsWith("src/") || relPath.startsWith("dist/"))) {
    return false;
  }
  const ext = path.posix.extname(relPath).toLowerCase();
  return SOURCE_EXTENSIONS.has(ext);
}

function stripQuotes(value: string): string {
  const trimmed = value.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  // Strip unquoted trailing inline comment
  const hashIdx = trimmed.indexOf(" #");
  if (hashIdx !== -1) {
    return trimmed.slice(0, hashIdx).trim();
  }
  return trimmed;
}

function isServiceRoleJwt(token: string): boolean {
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const payload = parts[1] ?? "";
  const sig = parts[2] ?? "";

  // Support synthetic fixture JWTs like eyJ...FAKE.service_role
  if (/service_role/i.test(payload) || /service_role/i.test(sig)) {
    return true;
  }

  // Decode real base64url JWT payload safely
  try {
    const normalized = payload.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
    const decoded = Buffer.from(padded, "base64").toString("utf8");
    if (decoded.includes("{")) {
      const parsed = JSON.parse(decoded) as { role?: unknown };
      if (parsed.role === "service_role") {
        return true;
      }
    }
  } catch {
    // Not valid base64 JSON; ignore
  }
  return false;
}

function scanEnvFile(relPath: string, content: string, findings: Finding[]): void {
  const isProd = isProdEnvFile(relPath);
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i] ?? "";
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    const match = ENV_LINE_RE.exec(rawLine);
    if (!match) continue;

    const varName = match[1] ?? "";
    const rawValue = stripQuotes(match[2] ?? "");
    const lineNum = i + 1;
    const isClientExposed = CLIENT_PREFIX_RE.test(varName);

    // 1. Check test keys left in production env
    if (isProd) {
      for (const pat of TEST_PROD_KEY_PATTERNS) {
        pat.re.lastIndex = 0;
        const m = pat.re.exec(rawValue);
        if (m) {
          findings.push({
            checkId: "CR-ENV-01",
            severity: "critical",
            title: `${pat.label} found in production env`,
            file: relPath,
            line: lineNum,
            detail: redactSecrets(`${varName}=${m[0]}`),
            impact: "Live checkout will reject real cards or route traffic to test mode.",
            doc: "https://docs.stripe.com/get-started/checklist/go-live",
          });
        }
      }
    }

    // 2. Check secrets in client-exposed env vars
    if (isClientExposed) {
      let flaggedSecret = false;

      for (const pat of SECRET_KEY_PATTERNS) {
        pat.re.lastIndex = 0;
        const m = pat.re.exec(rawValue);
        if (m) {
          flaggedSecret = true;
          findings.push({
            checkId: "CR-ENV-01",
            severity: "critical",
            title: `${pat.label} exposed in client env variable`,
            file: relPath,
            line: lineNum,
            detail: redactSecrets(`${varName}=${m[0]}`),
            impact:
              "Client-prefixed env vars are bundled into browser JavaScript; anyone can extract this secret.",
            doc: "https://docs.stripe.com/keys",
          });
        }
      }

      JWT_TOKEN_RE.lastIndex = 0;
      const jwtMatch = JWT_TOKEN_RE.exec(rawValue);
      const hasServiceRoleJwt = jwtMatch ? isServiceRoleJwt(jwtMatch[0]) : false;
      const hasServiceRoleName = SERVICE_ROLE_NAME_RE.test(varName);

      if (!flaggedSecret && (hasServiceRoleJwt || hasServiceRoleName)) {
        findings.push({
          checkId: "CR-ENV-01",
          severity: "critical",
          title: "Supabase service_role key exposed in client env variable",
          file: relPath,
          line: lineNum,
          detail: redactSecrets(`${varName}=${rawValue}`),
          impact:
            "The service_role key bypasses all Row Level Security policies and grants full database access.",
          doc: "https://supabase.com/docs/guides/api/api-keys",
        });
      }
    }
  }
}

function scanSourceFile(relPath: string, content: string, findings: Finding[]): void {
  const isDist = relPath.startsWith("dist/");

  for (const pat of SECRET_KEY_PATTERNS) {
    pat.re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = pat.re.exec(content)) !== null) {
      findings.push({
        checkId: "CR-ENV-01",
        severity: "critical",
        title: `${pat.label} found in client source/bundle`,
        file: relPath,
        line: findLineNumber(content, m.index),
        detail: redactSecrets(m[0]),
        impact: "Secret key may be exposed in client bundles or committed source code.",
        doc: "https://docs.stripe.com/keys",
      });
    }
  }

  JWT_TOKEN_RE.lastIndex = 0;
  let jwtMatch: RegExpExecArray | null;
  while ((jwtMatch = JWT_TOKEN_RE.exec(content)) !== null) {
    if (isServiceRoleJwt(jwtMatch[0])) {
      findings.push({
        checkId: "CR-ENV-01",
        severity: "critical",
        title: "Supabase service_role JWT found in client source/bundle",
        file: relPath,
        line: findLineNumber(content, jwtMatch.index),
        detail: redactSecrets(jwtMatch[0]),
        impact:
          "The service_role key bypasses all Row Level Security policies and grants full database access.",
        doc: "https://supabase.com/docs/guides/api/api-keys",
      });
    }
  }

  if (isDist) {
    for (const pat of TEST_PROD_KEY_PATTERNS) {
      pat.re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = pat.re.exec(content)) !== null) {
        findings.push({
          checkId: "CR-ENV-01",
          severity: "critical",
          title: `${pat.label} found in built bundle`,
          file: relPath,
          line: findLineNumber(content, m.index),
          detail: redactSecrets(m[0]),
          impact: "Production bundle references a test-mode Stripe key or price.",
          doc: "https://docs.stripe.com/get-started/checklist/go-live",
        });
      }
    }
  }
}

export const crEnv01: CheckPlugin = {
  id: "CR-ENV-01",
  title: "No leaked live secrets or test keys in client/production env",
  tier: "free",
  async run(ctx: CheckContext): Promise<CheckResult> {
    const files = walkFiles(ctx.dir, {
      ignoreTestFolders: true,
      ignoreNonProdFiles: true,
    });

    const findings: Finding[] = [];

    for (const file of files) {
      if (isEnvFile(file.relPath)) {
        const content = readTextFile(file.absPath);
        if (content !== null) {
          scanEnvFile(file.relPath, content, findings);
        }
      } else if (isClientSourceFile(file.relPath)) {
        const content = readTextFile(file.absPath);
        if (content !== null) {
          scanSourceFile(file.relPath, content, findings);
        }
      }
    }

    return {
      checkId: "CR-ENV-01",
      status: findings.length > 0 ? "fail" : "pass",
      findings,
    };
  },
};
