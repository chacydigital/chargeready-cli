import fs from "node:fs";
import path from "node:path";
import { findLineNumber, readTextFile, stripSqlComments, walkFiles } from "../fs-utils.js";
import type { CheckContext, CheckPlugin, CheckResult, Finding } from "../types.js";

interface SqlStatement {
  text: string;
  startIndex: number;
}

interface TableDef {
  name: string;
  file: string;
  line: number;
}

/** Unquoted identifiers plus quoted identifiers that may contain punctuation such as `<script>`. */
const SQL_IDENT = String.raw`(?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_]*)(?:\.(?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_]*))?`;

function normalizeIdentifier(raw: string): string {
  const cleaned = raw.trim().replace(/"/g, "").toLowerCase();
  // Strip leading schema like public.
  const dotIdx = cleaned.indexOf(".");
  return dotIdx !== -1 ? cleaned.slice(dotIdx + 1) : cleaned;
}

/**
 * Splits SQL into statements separated by ';', respecting single-quoted strings
 * and dollar-quoted blocks ($tag$...$tag$). Preserves original char offsets.
 */
function splitSqlStatements(sql: string): SqlStatement[] {
  const statements: SqlStatement[] = [];
  let i = 0;
  let stmtStart = 0;
  const len = sql.length;

  while (i < len) {
    const ch = sql[i];

    // Single-quoted string literal
    if (ch === "'") {
      i++;
      while (i < len) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    // Dollar-quoted string ($tag$...$tag$)
    if (ch === "$") {
      const tagMatch = /^\$[A-Za-z0-9_]*\$/.exec(sql.slice(i));
      if (tagMatch) {
        const tag = tagMatch[0];
        const closeIdx = sql.indexOf(tag, i + tag.length);
        if (closeIdx !== -1) {
          i = closeIdx + tag.length;
          continue;
        }
      }
    }

    if (ch === ";") {
      const rawSlice = sql.slice(stmtStart, i);
      const trimmed = rawSlice.trim();
      if (trimmed.length > 0) {
        const leadingWs = rawSlice.length - rawSlice.trimStart().length;
        statements.push({
          text: trimmed,
          startIndex: stmtStart + leadingWs,
        });
      }
      i++;
      stmtStart = i;
      continue;
    }

    i++;
  }

  const tail = sql.slice(stmtStart);
  if (tail.trim().length > 0) {
    const leadingWs = tail.length - tail.trimStart().length;
    statements.push({
      text: tail.trim(),
      startIndex: stmtStart + leadingWs,
    });
  }

  return statements;
}

function extractParenExpr(text: string, keywordRe: RegExp): string | null {
  const m = keywordRe.exec(text);
  if (!m) return null;
  const openIdx = text.indexOf("(", m.index + m[0].length - 1);
  if (openIdx === -1) return null;

  let depth = 0;
  for (let i = openIdx; i < text.length; i++) {
    const ch = text[i];
    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) {
        return text.slice(openIdx + 1, i).trim();
      }
    }
  }
  return null;
}

function isAlwaysTrueExpr(expr: string): boolean {
  let inner = expr.trim();
  while (inner.startsWith("(") && inner.endsWith(")")) {
    inner = inner.slice(1, -1).trim();
  }
  return /^true$/i.test(inner);
}

function packageJsonHasSupabaseDep(absPath: string): boolean {
  const raw = readTextFile(absPath);
  if (raw === null) return false;
  try {
    const parsed = JSON.parse(raw) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
      optionalDependencies?: Record<string, string>;
      peerDependencies?: Record<string, string>;
    };
    const bags = [
      parsed.dependencies,
      parsed.devDependencies,
      parsed.optionalDependencies,
      parsed.peerDependencies,
    ];
    return bags.some((bag) =>
      Object.keys(bag ?? {}).some((name) => name.startsWith("@supabase/")),
    );
  } catch {
    return false;
  }
}

function isClearlySupabaseProject(
  dir: string,
  files: { absPath: string; relPath: string }[],
): boolean {
  if (fs.existsSync(path.join(dir, "supabase", "config.toml"))) return true;
  return files.some(
    (file) =>
      path.posix.basename(file.relPath) === "package.json" &&
      packageJsonHasSupabaseDep(file.absPath),
  );
}

function isD1Project(dir: string): boolean {
  for (const name of ["wrangler.toml", "wrangler.json", "wrangler.jsonc"]) {
    const raw = readTextFile(path.join(dir, name));
    if (raw !== null && /\bd1_databases\b/.test(raw)) return true;
  }
  return false;
}

function isSupabaseMigration(relPath: string): boolean {
  return relPath.replaceAll("\\", "/").startsWith("supabase/migrations/");
}

export const crSupa03: CheckPlugin = {
  id: "CR-SUPA-03",
  title: "SQL migrations enable RLS, scope policies, and harden SECURITY DEFINER",
  tier: "free",
  async run(ctx: CheckContext): Promise<CheckResult> {
    const files = walkFiles(ctx.dir, {
      ignoreTestFolders: true,
      ignoreNonProdFiles: true,
    });

    const allSqlFiles = files.filter(
      (f) => path.posix.extname(f.relPath).toLowerCase() === ".sql",
    );
    const supabaseProject = isClearlySupabaseProject(ctx.dir, files);
    const d1Project = isD1Project(ctx.dir);
    const skippedSql: string[] = [];
    const sqlFiles = allSqlFiles.filter((file) => {
      if (isSupabaseMigration(file.relPath)) return true;
      if (d1Project && !file.relPath.replaceAll("\\", "/").startsWith("supabase/")) {
        skippedSql.push(file.relPath);
        return false;
      }
      if (supabaseProject) return true;
      skippedSql.push(file.relPath);
      return false;
    });

    const notes: string[] = [];
    if (d1Project && skippedSql.length > 0) {
      notes.push(
        `skipped non-Supabase SQL in D1 project: ${skippedSql.join(", ")}`,
      );
    }

    if (sqlFiles.length === 0) {
      const empty: CheckResult = {
        checkId: "CR-SUPA-03",
        status: "pass",
        findings: [],
      };
      if (notes.length > 0) empty.notes = notes;
      return empty;
    }

    const tables: TableDef[] = [];
    const rlsEnabled = new Set<string>();
    const findings: Finding[] = [];

    for (const file of sqlFiles) {
      const raw = readTextFile(file.absPath);
      if (raw === null) continue;
      const stripped = stripSqlComments(raw);
      const statements = splitSqlStatements(stripped);

      for (const stmt of statements) {
        const line = findLineNumber(raw, stmt.startIndex);

        // 1. CREATE TABLE (ignore temp tables)
        const createTableMatch =
          new RegExp(
            String.raw`^CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(${SQL_IDENT})`,
            "i",
          ).exec(
            stmt.text,
          );
        if (createTableMatch && createTableMatch[1]) {
          tables.push({
            name: normalizeIdentifier(createTableMatch[1]),
            file: file.relPath,
            line,
          });
          continue;
        }

        // 2. ALTER TABLE ... ENABLE ROW LEVEL SECURITY
        const enableRlsMatch =
          new RegExp(
            String.raw`^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(${SQL_IDENT})\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b`,
            "i",
          ).exec(
            stmt.text,
          );
        if (enableRlsMatch && enableRlsMatch[1]) {
          rlsEnabled.add(normalizeIdentifier(enableRlsMatch[1]));
          continue;
        }

        // 3. CREATE POLICY
        const policyMatch =
          new RegExp(
            String.raw`^CREATE\s+POLICY\s+("[^"]+"|[A-Za-z0-9_]+)\s+ON\s+(${SQL_IDENT})`,
            "i",
          ).exec(
            stmt.text,
          );
        if (policyMatch && policyMatch[1] && policyMatch[2]) {
          const policyName = policyMatch[1].replace(/"/g, "");
          const tableName = normalizeIdentifier(policyMatch[2]);
          const forMatch = /\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b/i.exec(stmt.text);
          const command = (forMatch?.[1] ?? "ALL").toUpperCase();

          const usingExpr = extractParenExpr(stmt.text, /\bUSING\s*\(/i);
          const withCheckExpr = extractParenExpr(stmt.text, /\bWITH\s+CHECK\s*\(/i);

          const usingTrue = usingExpr !== null && isAlwaysTrueExpr(usingExpr);
          const checkTrue = withCheckExpr !== null && isAlwaysTrueExpr(withCheckExpr);

          if (command === "SELECT" && usingTrue) {
            findings.push({
              checkId: "CR-SUPA-03",
              severity: "medium",
              title: `Public read policy USING (true) on table "${tableName}"`,
              file: file.relPath,
              line,
              detail: `policy "${policyName}" allows SELECT USING (true) — confirm this table is intentionally public`,
              impact:
                "Any unauthenticated or authenticated user can read every row in this table.",
              doc: "https://supabase.com/docs/guides/database/postgres/row-level-security",
            });
          } else if (usingTrue || checkTrue) {
            const clause = usingTrue && checkTrue
              ? "USING (true) and WITH CHECK (true)"
              : usingTrue
                ? "USING (true)"
                : "WITH CHECK (true)";
            findings.push({
              checkId: "CR-SUPA-03",
              severity: "critical",
              title: `Overly permissive RLS policy ${clause} on table "${tableName}"`,
              file: file.relPath,
              line,
              detail: `policy "${policyName}" FOR ${command} uses ${clause}`,
              impact:
                "Any user can read or modify other users' rows, bypassing tenant isolation.",
              doc: "https://supabase.com/docs/guides/database/postgres/row-level-security",
            });
          }

          if (
            (command === "ALL" || command === "INSERT" || command === "UPDATE") &&
            withCheckExpr === null
          ) {
            findings.push({
              checkId: "CR-SUPA-03",
              severity: "high",
              title: `RLS policy on "${tableName}" missing WITH CHECK clause`,
              file: file.relPath,
              line,
              detail: `policy "${policyName}" FOR ${command} has no explicit WITH CHECK`,
              impact:
                "Without WITH CHECK, users may insert or reassign rows with another user's user_id.",
              doc: "https://supabase.com/docs/guides/database/postgres/row-level-security",
            });
          }
          continue;
        }

        // 4. CREATE [OR REPLACE] FUNCTION ... SECURITY DEFINER
        const fnMatch =
          new RegExp(
            String.raw`^CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+(${SQL_IDENT})\s*\(([\s\S]*?)\)`,
            "i",
          ).exec(
            stmt.text,
          );
        if (fnMatch && fnMatch[1] && /\bSECURITY\s+DEFINER\b/i.test(stmt.text)) {
          const fnName = normalizeIdentifier(fnMatch[1]);
          const args = fnMatch[2] ?? "";
          const missingSearchPath = !/\bSET\s+search_path\b/i.test(stmt.text);
          const acceptsUserParam = /\b(?:p_user_id|user_id|target_user_id|owner_id|account_id)\b/i.test(
            args,
          );
          const checksAuthUid = /\bauth\.uid\s*\(\s*\)/i.test(stmt.text);
          const missingAuthCheck = acceptsUserParam && !checksAuthUid;

          if (missingSearchPath || missingAuthCheck) {
            const issues: string[] = [];
            if (missingSearchPath) issues.push("missing SET search_path");
            if (missingAuthCheck) issues.push("accepts user ID param without auth.uid() check");

            findings.push({
              checkId: "CR-SUPA-03",
              severity: "high",
              title: `Unsafe SECURITY DEFINER function "${fnName}"`,
              file: file.relPath,
              line,
              detail: issues.join("; "),
              impact:
                "SECURITY DEFINER runs with creator privileges and can bypass RLS if search_path or caller identity is unchecked.",
              doc: "https://supabase.com/docs/guides/database/postgres/row-level-security",
            });
          }
        }
      }
    }

    // Check every created table has ENABLE ROW LEVEL SECURITY somewhere in migrations
    for (const table of tables) {
      if (!rlsEnabled.has(table.name)) {
        findings.push({
          checkId: "CR-SUPA-03",
          severity: "critical",
          title: `Table "${table.name}" missing ENABLE ROW LEVEL SECURITY`,
          file: table.file,
          line: table.line,
          detail: `no ALTER TABLE ${table.name} ENABLE ROW LEVEL SECURITY found`,
          impact:
            "Tables without RLS enabled are exposed via the Supabase Data API to anyone holding the anon key.",
          doc: "https://supabase.com/docs/guides/database/postgres/row-level-security",
        });
      }
    }

    const result: CheckResult = {
      checkId: "CR-SUPA-03",
      status: findings.length > 0 ? "fail" : "pass",
      findings,
    };
    if (notes.length > 0) result.notes = notes;
    return result;
  },
};
