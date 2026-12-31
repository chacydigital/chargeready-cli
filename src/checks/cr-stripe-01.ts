import path from "node:path";
import { findLineNumber, readTextFile, stripJsComments, walkFiles } from "../fs-utils.js";
import type { CheckContext, CheckPlugin, CheckResult, Finding } from "../types.js";

const CODE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);
const IMPORT_FROM_RE = /(?:import|export)\s+(?:type\s+)?[\s\S]*?\sfrom\s+["'](\.[^"']+)["']/g;
const REQUIRE_RE = /require\s*\(\s*["'](\.[^"']+)["']\s*\)/g;
const CONSTRUCT_EVENT_RE = /\bconstructEvent(?:Async)?\b/;
const REQ_JSON_RE = /\b(?:req|request|ctx\.req)\.json\s*\(/;
const EXPRESS_JSON_RE = /\bexpress\.json\s*\(/;
const EXPRESS_RAW_RE = /\bexpress\.raw\s*\(/;

function resolveRelativeImport(fromAbs: string, specifier: string): string | null {
  const base = path.resolve(path.dirname(fromAbs), specifier);
  const candidates = [
    base,
    `${base}.ts`,
    `${base}.tsx`,
    `${base}.js`,
    `${base}.mjs`,
    `${base}.cjs`,
    path.join(base, "index.ts"),
    path.join(base, "index.js"),
  ];
  for (const cand of candidates) {
    // Handle ESM .js -> .ts specifier mapping
    const alt = cand.replace(/\.js$/, ".ts");
    const content = readTextFile(cand);
    if (content !== null) return cand;
    if (alt !== cand && readTextFile(alt) !== null) return alt;
  }
  return null;
}

function hasConstructEventInImports(
  absPath: string,
  code: string,
  depth: number,
  visited: Set<string>,
): boolean {
  if (depth <= 0 || visited.has(absPath)) return false;
  visited.add(absPath);

  const specifiers: string[] = [];
  IMPORT_FROM_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = IMPORT_FROM_RE.exec(code)) !== null) {
    if (m[1]) specifiers.push(m[1]);
  }
  REQUIRE_RE.lastIndex = 0;
  while ((m = REQUIRE_RE.exec(code)) !== null) {
    if (m[1]) specifiers.push(m[1]);
  }

  for (const spec of specifiers) {
    const resolved = resolveRelativeImport(absPath, spec);
    if (!resolved) continue;
    const raw = readTextFile(resolved);
    if (raw === null) continue;
    const stripped = stripJsComments(raw);
    if (CONSTRUCT_EVENT_RE.test(stripped)) {
      return true;
    }
    if (hasConstructEventInImports(resolved, stripped, depth - 1, visited)) {
      return true;
    }
  }
  return false;
}

function isWebhookHandlerFile(relPath: string, stripped: string): boolean {
  const pathLooksWebhook = /webhook/i.test(relPath);
  const mentionsStripe = /\bstripe\b/i.test(stripped);
  const mentionsSignature = /stripe-signature/i.test(stripped);
  const mentionsConstruct = CONSTRUCT_EVENT_RE.test(stripped);

  if (pathLooksWebhook && mentionsStripe) return true;
  if (mentionsSignature && mentionsStripe) return true;
  if (mentionsConstruct) return true;
  return false;
}

export const crStripe01: CheckPlugin = {
  id: "CR-STRIPE-01",
  title: "Stripe webhooks verify signatures against the raw request body",
  tier: "free",
  async run(ctx: CheckContext): Promise<CheckResult> {
    const files = walkFiles(ctx.dir, {
      ignoreTestFolders: true,
      ignoreNonProdFiles: true,
    });

    const findings: Finding[] = [];

    for (const file of files) {
      const ext = path.posix.extname(file.relPath).toLowerCase();
      if (!CODE_EXTENSIONS.has(ext)) continue;

      const raw = readTextFile(file.absPath);
      if (raw === null) continue;
      const stripped = stripJsComments(raw);

      if (!isWebhookHandlerFile(file.relPath, stripped)) {
        continue;
      }

      const hasConstructLocal = CONSTRUCT_EVENT_RE.test(stripped);
      const hasConstructImported = hasConstructLocal
        ? true
        : hasConstructEventInImports(file.absPath, stripped, 2, new Set());

      if (!hasConstructImported) {
        findings.push({
          checkId: "CR-STRIPE-01",
          severity: "critical",
          title: "Stripe webhook handler missing constructEvent signature verification",
          file: file.relPath,
          detail: "no constructEvent or constructEventAsync call found",
          impact:
            "Without signature verification, anyone can forge webhook events and unlock paid access for free.",
          doc: "https://docs.stripe.com/webhooks/signature",
        });
      }

      const reqJsonMatch = REQ_JSON_RE.exec(stripped);
      if (reqJsonMatch) {
        findings.push({
          checkId: "CR-STRIPE-01",
          severity: "critical",
          title: "Webhook parses request body with req.json() instead of raw body",
          file: file.relPath,
          line: findLineNumber(raw, reqJsonMatch.index),
          detail: "use req.text() or express.raw() before constructEvent",
          impact:
            "Stripe signature verification requires the exact raw bytes; parsed JSON always fails verification.",
          doc: "https://docs.stripe.com/webhooks/signature",
        });
      } else {
        const expressJsonMatch = EXPRESS_JSON_RE.exec(stripped);
        if (expressJsonMatch && !EXPRESS_RAW_RE.test(stripped)) {
          const constructMatch = CONSTRUCT_EVENT_RE.exec(stripped);
          if (!constructMatch || expressJsonMatch.index < constructMatch.index) {
            findings.push({
              checkId: "CR-STRIPE-01",
              severity: "critical",
              title: "express.json() applied before Stripe webhook signature check",
              file: file.relPath,
              line: findLineNumber(raw, expressJsonMatch.index),
              detail: "use express.raw({ type: 'application/json' }) on the webhook route",
              impact:
                "express.json() consumes and re-serializes the body, breaking Stripe signature verification.",
              doc: "https://docs.stripe.com/webhooks/signature",
            });
          }
        }
      }
    }

    return {
      checkId: "CR-STRIPE-01",
      status: findings.length > 0 ? "fail" : "pass",
      findings,
    };
  },
};
