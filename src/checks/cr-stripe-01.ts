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
const RAW_BODY_RE = /\.(?:text|arrayBuffer)\s*\(/;
const SIGNATURE_HEADER_RE = /stripe-signature/i;
const MANUAL_LOW_MESSAGE =
  "manual Stripe signature verification detected; static check can't confirm it end to end. Confirm with `chargeready-pro check --webhook-url <url>` or switch to constructEventAsync";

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
    const alt = cand.replace(/\.js$/, ".ts");
    const content = readTextFile(cand);
    if (content !== null) return cand;
    if (alt !== cand && readTextFile(alt) !== null) return alt;
  }
  return null;
}

function collectImportSpecifiers(code: string): string[] {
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
  return specifiers;
}

function collectImportedSources(
  absPath: string,
  code: string,
  depth: number,
  visited: Set<string>,
): string {
  if (depth <= 0 || visited.has(absPath)) return "";
  visited.add(absPath);

  let combined = "";
  for (const spec of collectImportSpecifiers(code)) {
    const resolved = resolveRelativeImport(absPath, spec);
    if (!resolved) continue;
    const raw = readTextFile(resolved);
    if (raw === null) continue;
    const stripped = stripJsComments(raw);
    combined += `\n${stripped}`;
    combined += collectImportedSources(resolved, stripped, depth - 1, visited);
  }
  return combined;
}

function hasConstructEventInImports(
  absPath: string,
  code: string,
  depth: number,
  visited: Set<string>,
): boolean {
  if (depth <= 0 || visited.has(absPath)) return false;
  visited.add(absPath);

  for (const spec of collectImportSpecifiers(code)) {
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
  const mentionsSignature = SIGNATURE_HEADER_RE.test(stripped);
  const mentionsConstruct = CONSTRUCT_EVENT_RE.test(stripped);

  if (pathLooksWebhook && mentionsStripe) return true;
  if (mentionsSignature && mentionsStripe) return true;
  if (mentionsConstruct) return true;
  return false;
}

function hasHmacSha256(code: string): boolean {
  const nodeHmac = /createHmac\s*\(\s*['"]sha256['"]/i.test(code);
  const subtleImport =
    /crypto\.subtle\.importKey\s*\(/.test(code) &&
    /name\s*:\s*['"]HMAC['"]/.test(code) &&
    /SHA-256/.test(code) &&
    /crypto\.subtle\.sign\s*\(/.test(code);
  const subtleVerify = /crypto\.subtle\.verify\s*\(\s*['"]HMAC['"]/.test(code);
  return nodeHmac || subtleImport || subtleVerify;
}

function hasLengthCheck(code: string): boolean {
  return /\.length\s*(?:!==|!=|===|==)\s*[\w$.]+\.length/.test(code);
}

function hasXorAccumulateLoop(code: string): boolean {
  const loopRe = /\b(?:for|while)\s*\([^)]*\)\s*\{([\s\S]*?)\}/g;
  let match: RegExpExecArray | null;
  while ((match = loopRe.exec(code)) !== null) {
    const body = match[1] ?? "";
    if (/\breturn\b/.test(body)) continue;
    if ((/\^=/.test(body) || /\|=/.test(body)) && /\[/.test(body)) {
      return true;
    }
  }
  return false;
}

function hasSafeCompare(code: string): boolean {
  if (/crypto\.subtle\.verify\s*\(\s*['"]HMAC['"]/.test(code)) return true;
  if (/\btimingSafeEqual\s*\(/.test(code)) return true;
  return hasLengthCheck(code) && hasXorAccumulateLoop(code);
}

function hasUnsafeCompare(code: string): boolean {
  if (hasSafeCompare(code)) return false;
  return /(?:===|==|!==)/.test(code) || /\.equals\s*\(/.test(code);
}

function hasTimestampTolerance(code: string): boolean {
  const parsesTimestamp = /\bt\s*=/.test(code) || /\btimestamp\b/i.test(code);
  const checksWindow =
    /Date\.now\s*\(/.test(code) ||
    /Math\.abs\s*\(/.test(code) ||
    /\btolerance\b/i.test(code) ||
    /\b300\b/.test(code);
  return parsesTimestamp && checksWindow;
}

function hasRawBodyRead(code: string): boolean {
  return RAW_BODY_RE.test(code) || EXPRESS_RAW_RE.test(code);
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

      const imported = collectImportedSources(file.absPath, stripped, 2, new Set());
      const combined = `${stripped}\n${imported}`;

      const hasConstructLocal = CONSTRUCT_EVENT_RE.test(stripped);
      const hasConstructImported = hasConstructLocal
        ? true
        : hasConstructEventInImports(file.absPath, stripped, 2, new Set());

      const reqJsonMatch = REQ_JSON_RE.exec(combined);
      if (reqJsonMatch) {
        const localJson = REQ_JSON_RE.exec(stripped);
        findings.push({
          checkId: "CR-STRIPE-01",
          severity: "critical",
          title: "Webhook parses request body with req.json() instead of raw body",
          file: file.relPath,
          line: findLineNumber(raw, localJson?.index ?? 0),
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

      if (hasConstructImported) {
        continue;
      }

      const headerRead = SIGNATURE_HEADER_RE.test(combined);
      const hmac = hasHmacSha256(combined);
      const safeCompare = hasSafeCompare(combined);
      const unsafeCompare = hasUnsafeCompare(combined);
      const rawBody = hasRawBodyRead(combined) && !REQ_JSON_RE.test(combined);

      const candidates: Finding[] = [];

      if (hmac && unsafeCompare) {
        candidates.push({
          checkId: "CR-STRIPE-01",
          severity: "high",
          title: "Manual Stripe HMAC compare is not timing-safe",
          file: file.relPath,
          detail: "use crypto.subtle.verify, crypto.timingSafeEqual, or a constant-time byte compare",
          impact: "A plain string compare can leak signature bytes through timing.",
          doc: "https://docs.stripe.com/webhooks/signature",
        });
      }

      if (headerRead && hmac && safeCompare && rawBody && !hasTimestampTolerance(combined)) {
        candidates.push({
          checkId: "CR-STRIPE-01",
          severity: "medium",
          title: "Manual Stripe signature verification missing timestamp tolerance",
          file: file.relPath,
          detail: "parse t= from stripe-signature and reject timestamps outside a tolerance window",
          impact: "Without a timestamp check, a captured signed payload can be replayed later.",
          doc: "https://docs.stripe.com/webhooks/signature",
        });
      }

      if (headerRead && hmac && safeCompare && rawBody) {
        candidates.push({
          checkId: "CR-STRIPE-01",
          severity: "low",
          title: MANUAL_LOW_MESSAGE,
          file: file.relPath,
          detail: MANUAL_LOW_MESSAGE,
          impact:
            "Static analysis cannot prove the HMAC, compare, and raw body all belong to the same Stripe verification path.",
          doc: "https://docs.stripe.com/webhooks/signature",
        });
      }

      if (candidates.length === 0) {
        candidates.push({
          checkId: "CR-STRIPE-01",
          severity: "critical",
          title: "Stripe webhook handler missing constructEvent signature verification",
          file: file.relPath,
          detail: headerRead
            ? "stripe-signature is read but no HMAC-SHA256 verification was found"
            : "no constructEvent or constructEventAsync call found",
          impact:
            "Without signature verification, anyone can forge webhook events and unlock paid access for free.",
          doc: "https://docs.stripe.com/webhooks/signature",
        });
      }

      const rank = { critical: 4, high: 3, medium: 2, low: 1 };
      candidates.sort((a, b) => rank[b.severity] - rank[a.severity]);
      findings.push(candidates[0]!);
    }

    return {
      checkId: "CR-STRIPE-01",
      status: findings.length > 0 ? "fail" : "pass",
      findings,
    };
  },
};
