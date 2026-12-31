import path from "node:path";
import { findLineNumber, readTextFile, stripJsComments, walkFiles } from "../fs-utils.js";
import type { CheckContext, CheckPlugin, CheckResult, Finding } from "../types.js";

const CODE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);
const ON_AUTH_STATE_CHANGE_RE = /\bonAuthStateChange\s*\(/g;

function extractBalanced(
  code: string,
  openIndex: number,
  openChar: string,
  closeChar: string,
): { content: string; endIndex: number } | null {
  let depth = 0;
  let i = openIndex;
  const len = code.length;

  while (i < len) {
    const ch = code[i];
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      i++;
      while (i < len) {
        if (code[i] === "\\") {
          i += 2;
          continue;
        }
        if (code[i] === quote) {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    if (ch === openChar) {
      depth++;
    } else if (ch === closeChar) {
      depth--;
      if (depth === 0) {
        return {
          content: code.slice(openIndex + 1, i),
          endIndex: i,
        };
      }
    }
    i++;
  }
  return null;
}

/**
 * Strips the bodies of setTimeout(...) calls so deferred supabase calls are not flagged.
 */
function stripDeferredTimers(callbackBody: string): string {
  const timerRe = /\bsetTimeout\s*\(/g;
  let result = callbackBody;
  let m: RegExpExecArray | null;
  let offset = 0;

  while ((m = timerRe.exec(callbackBody)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    const balanced = extractBalanced(callbackBody, openIdx, "(", ")");
    if (!balanced) continue;
    const start = openIdx + 1 - offset;
    const end = balanced.endIndex - offset;
    const blanked = callbackBody
      .slice(openIdx + 1, balanced.endIndex)
      .replace(/[^\n]/g, " ");
    result = result.slice(0, start) + blanked + result.slice(end);
    timerRe.lastIndex = balanced.endIndex + 1;
  }

  return result;
}

export const crSupa02: CheckPlugin = {
  id: "CR-SUPA-02",
  title: "No async Supabase calls inside onAuthStateChange callback",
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

      ON_AUTH_STATE_CHANGE_RE.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = ON_AUTH_STATE_CHANGE_RE.exec(stripped)) !== null) {
        const openParenIdx = match.index + match[0].length - 1;
        const balanced = extractBalanced(stripped, openParenIdx, "(", ")");
        if (!balanced) continue;

        const argText = balanced.content.trimStart();
        const isAsyncCallback = /^async\b/.test(argText);
        if (!isAsyncCallback) continue;

        const bodyWithoutTimers = stripDeferredTimers(balanced.content);
        const awaitSupaMatch = /\bawait\s+supabase\s*\./.exec(bodyWithoutTimers);
        if (awaitSupaMatch) {
          findings.push({
            checkId: "CR-SUPA-02",
            severity: "high",
            title: "Async Supabase call inside onAuthStateChange callback",
            file: file.relPath,
            line: findLineNumber(raw, match.index),
            detail: "await supabase.* called directly inside onAuthStateChange",
            impact:
              "Awaiting Supabase client methods inside onAuthStateChange can deadlock auth state updates.",
            doc: "https://supabase.com/docs/guides/troubleshooting/why-is-my-supabase-api-call-not-returning-PGzXw0",
          });
        }
      }
    }

    return {
      checkId: "CR-SUPA-02",
      status: findings.length > 0 ? "fail" : "pass",
      findings,
    };
  },
};
