import path from "node:path";
import { findLineNumber, readTextFile, stripJsComments, walkFiles } from "../fs-utils.js";
import type { CheckContext, CheckPlugin, CheckResult, Finding } from "../types.js";

const CODE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);

const SUCCESS_PARAM_RE =
  /(?:\?success=true|["']success["']\s*===\s*["']true["']|\.get\s*\(\s*["']success["']\s*\)|\.get\s*\(\s*["']session_id["']\s*\))/i;
const URL_SEARCH_RE = /(?:window\.location\.search|URLSearchParams|useSearchParams|searchParams)/;
const DB_WRITE_RE = /\.(?:update|insert|upsert|delete|rpc)\s*\(/;

const UNIT_AMOUNT_RE = /\bunit_amount\s*:\s*([A-Za-z_$][A-Za-z0-9_$.]*)/g;
const REQUEST_MEMBER_RE = /^(?:req|request|body|data|payload|params|query)\.(?:body\.|query\.)?(?:amount|price|total|unitAmount|unit_amount|cost)$/i;

function collectRequestDerivedVars(stripped: string): Set<string> {
  const vars = new Set<string>();

  // const { amount, price } = await req.json() / req.body / await request.json()
  const destructureRe =
    /\{\s*([^{}]+)\s*\}\s*=\s*(?:await\s+)?(?:req\.json\(\)|request\.json\(\)|(?:req\.body|request\.body|body)\b)/g;
  let m: RegExpExecArray | null;
  while ((m = destructureRe.exec(stripped)) !== null) {
    const inside = m[1] ?? "";
    for (const part of inside.split(",")) {
      const cleaned = part.trim();
      if (!cleaned) continue;
      // Handle aliasing: { amount: clientAmount } -> clientAmount
      const aliasParts = cleaned.split(":");
      const localName = (aliasParts[1] ?? aliasParts[0] ?? "").split("=")[0]?.trim();
      if (localName && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(localName)) {
        vars.add(localName);
      }
    }
  }

  // const amount = req.body.amount / body.amount / searchParams.get("amount")
  const assignRe =
    /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:req\.body|request\.body|body|data|searchParams)\b/g;
  while ((m = assignRe.exec(stripped)) !== null) {
    if (m[1]) vars.add(m[1]);
  }

  return vars;
}

export const crStripe02: CheckPlugin = {
  id: "CR-STRIPE-02",
  title: "No client-trusted ?success=true fulfillment or client-controlled amount",
  tier: "free",
  async run(ctx: CheckContext): Promise<CheckResult> {
    const files = walkFiles(ctx.dir, {
      ignoreTestFolders: true,
      ignoreNonProdFiles: true,
    });

    const findings: Finding[] = [];

    for (const file of files) {
      if (file.relPath.endsWith(".d.ts")) continue;
      const ext = path.posix.extname(file.relPath).toLowerCase();
      if (!CODE_EXTENSIONS.has(ext)) continue;

      const raw = readTextFile(file.absPath);
      if (raw === null) continue;
      const stripped = stripJsComments(raw);

      // Part A: Client-trusted ?success=true / session_id driving a DB write
      const hasSuccessParam = SUCCESS_PARAM_RE.test(stripped);
      const hasUrlSearch = URL_SEARCH_RE.test(stripped);
      const dbWriteMatch = DB_WRITE_RE.exec(stripped);
      const isLikelyClientFile =
        file.relPath.startsWith("src/") ||
        file.relPath.startsWith("app/") ||
        file.relPath.startsWith("pages/") ||
        ext === ".tsx" ||
        ext === ".jsx";

      if (isLikelyClientFile && hasSuccessParam && hasUrlSearch && dbWriteMatch) {
        findings.push({
          checkId: "CR-STRIPE-02",
          severity: "high",
          title: "Database write triggered by client success URL parameter",
          file: file.relPath,
          line: findLineNumber(raw, dbWriteMatch.index),
          detail: "DB write detected in file checking ?success=true or session_id",
          impact:
            "Users can visit ?success=true directly to unlock paid features without paying.",
          doc: "https://docs.stripe.com/get-started/checklist/go-live",
        });
      }

      // Part B: Client-controlled unit_amount in Checkout creation
      const requestVars = collectRequestDerivedVars(stripped);
      UNIT_AMOUNT_RE.lastIndex = 0;
      let amountMatch: RegExpExecArray | null;
      while ((amountMatch = UNIT_AMOUNT_RE.exec(stripped)) !== null) {
        const expr = (amountMatch[1] ?? "").trim();
        const isClientControlled =
          REQUEST_MEMBER_RE.test(expr) || requestVars.has(expr);

        if (isClientControlled) {
          findings.push({
            checkId: "CR-STRIPE-02",
            severity: "high",
            title: "Client-controlled payment amount passed to unit_amount",
            file: file.relPath,
            line: findLineNumber(raw, amountMatch.index),
            detail: `unit_amount: ${expr}`,
            impact:
              "Attackers can tamper with the request payload to pay $0 or arbitrary amounts.",
            doc: "https://docs.stripe.com/get-started/checklist/go-live",
          });
        }
      }
    }

    return {
      checkId: "CR-STRIPE-02",
      status: findings.length > 0 ? "fail" : "pass",
      findings,
    };
  },
};
