import path from "node:path";
import { readTextFile, stripJsComments, walkFiles } from "../fs-utils.js";
import type { CheckContext, CheckPlugin, CheckResult, Finding } from "../types.js";

const CODE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);

function parseVerifyJwtMap(tomlContent: string): Map<string, boolean> {
  const map = new Map<string, boolean>();
  const lines = tomlContent.split(/\r?\n/);
  let currentFunc: string | null = null;

  for (const rawLine of lines) {
    // Strip TOML inline comments outside quotes (simple safe handling)
    const commentIdx = rawLine.indexOf("#");
    const line = (commentIdx !== -1 ? rawLine.slice(0, commentIdx) : rawLine).trim();
    if (!line) continue;

    const sectionMatch = /^\[(.+)\]$/.exec(line);
    if (sectionMatch) {
      const section = sectionMatch[1]?.trim() ?? "";
      const fnMatch = /^functions\.(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_-]+))$/.exec(section);
      currentFunc = fnMatch ? (fnMatch[1] ?? fnMatch[2] ?? fnMatch[3] ?? null) : null;
      continue;
    }

    if (currentFunc) {
      const kvMatch = /^verify_jwt\s*=\s*(true|false)\s*$/i.exec(line);
      if (kvMatch) {
        map.set(currentFunc, (kvMatch[1] ?? "").toLowerCase() === "true");
      }
    }
  }

  return map;
}

export const crSupa01: CheckPlugin = {
  id: "CR-SUPA-01",
  title: "Supabase Stripe webhook Edge Functions set verify_jwt = false",
  tier: "free",
  async run(ctx: CheckContext): Promise<CheckResult> {
    const files = walkFiles(ctx.dir, {
      ignoreTestFolders: true,
      ignoreNonProdFiles: true,
    });

    const fnFiles = new Map<string, { relPath: string; absPath: string }[]>();
    for (const file of files) {
      if (!file.relPath.startsWith("supabase/functions/")) continue;
      const ext = path.posix.extname(file.relPath).toLowerCase();
      if (!CODE_EXTENSIONS.has(ext)) continue;

      const rest = file.relPath.slice("supabase/functions/".length);
      const slashIdx = rest.indexOf("/");
      if (slashIdx === -1) continue;
      const fnName = rest.slice(0, slashIdx);
      if (!fnName) continue;

      const list = fnFiles.get(fnName) ?? [];
      list.push(file);
      fnFiles.set(fnName, list);
    }

    if (fnFiles.size === 0) {
      return {
        checkId: "CR-SUPA-01",
        status: "pass",
        findings: [],
      };
    }

    const configPath = path.join(ctx.dir, "supabase", "config.toml");
    const configContent = readTextFile(configPath);
    const verifyJwtMap = configContent ? parseVerifyJwtMap(configContent) : new Map<string, boolean>();

    const findings: Finding[] = [];

    for (const [fnName, entries] of fnFiles.entries()) {
      let combined = "";
      let primaryFile = entries[0]?.relPath ?? `supabase/functions/${fnName}/index.ts`;
      for (const entry of entries) {
        if (entry.relPath.endsWith("/index.ts") || entry.relPath.endsWith("/index.js")) {
          primaryFile = entry.relPath;
        }
        const content = readTextFile(entry.absPath);
        if (content !== null) {
          combined += "\n" + stripJsComments(content);
        }
      }

      const mentionsStripe = /\bstripe\b/i.test(combined);
      const mentionsWebhook =
        /\bwebhook\b/i.test(fnName) ||
        /\bwebhook\b/i.test(combined) ||
        /\bconstructEvent(?:Async)?\b/.test(combined);

      if (!mentionsStripe || !mentionsWebhook) {
        continue;
      }

      const verifyJwt = verifyJwtMap.get(fnName);
      if (verifyJwt !== false) {
        const detail =
          configContent === null
            ? "supabase/config.toml not found"
            : verifyJwt === true
              ? `[functions.${fnName}] sets verify_jwt = true in supabase/config.toml`
              : `no [functions.${fnName}] verify_jwt = false entry in supabase/config.toml`;

        findings.push({
          checkId: "CR-SUPA-01",
          severity: "critical",
          title: "Supabase Edge Function missing verify_jwt = false",
          file: primaryFile,
          detail,
          impact:
            "Stripe sends no Supabase JWT; every live webhook delivery will fail with HTTP 401.",
          doc: "https://supabase.com/docs/guides/functions/examples/stripe-webhooks",
        });
      }
    }

    return {
      checkId: "CR-SUPA-01",
      status: findings.length > 0 ? "fail" : "pass",
      findings,
    };
  },
};
