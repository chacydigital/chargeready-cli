import fs from "node:fs";
import path from "node:path";

export interface ScannedFile {
  absPath: string;
  relPath: string;
}

export interface WalkOptions {
  /** Skip common fixture/test subfolders BELOW rootDir (never applies to rootDir itself). */
  ignoreTestFolders?: boolean;
  /** Skip *.example, *.test.*, *.spec.*, README.md inside rootDir. */
  ignoreNonProdFiles?: boolean;
  /** Directory names to always ignore below rootDir. */
  ignoreDirs?: ReadonlySet<string>;
}

const DEFAULT_IGNORE_DIRS = new Set(["node_modules", ".git", ".wrangler", "coverage"]);
const TEST_FOLDER_NAMES = new Set(["fixtures", "test", "tests", "__tests__"]);

const MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024;

export function toPosix(filePath: string): string {
  return filePath.split(path.sep).join("/");
}

export function isIgnoredFileName(fileName: string): boolean {
  const lower = fileName.toLowerCase();
  if (lower === "readme.md") return true;
  if (lower.endsWith(".example")) return true;
  if (lower.includes(".test.") || lower.includes(".spec.")) return true;
  return false;
}

/**
 * Recursively collects files under rootDir.
 * Ignore rules apply ONLY to path segments relative to rootDir (never rootDir itself or its ancestors).
 */
export function walkFiles(rootDir: string, options: WalkOptions = {}): ScannedFile[] {
  const ignoreDirs = options.ignoreDirs ?? DEFAULT_IGNORE_DIRS;
  const ignoreTestFolders = options.ignoreTestFolders ?? true;
  const ignoreNonProdFiles = options.ignoreNonProdFiles ?? true;

  const files: ScannedFile[] = [];
  const visitedDirs = new Set<string>();

  function visit(currentDir: string, relPrefix: string): void {
    let realDir: string;
    try {
      realDir = fs.realpathSync(currentDir);
    } catch {
      return;
    }
    if (visitedDirs.has(realDir)) return;
    visitedDirs.add(realDir);

    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      const name = entry.name;
      const absPath = path.join(currentDir, name);
      const relPath = relPrefix ? `${relPrefix}/${name}` : name;

      if (entry.isDirectory()) {
        if (ignoreDirs.has(name)) continue;
        if (ignoreTestFolders && TEST_FOLDER_NAMES.has(name)) continue;
        visit(absPath, relPath);
      } else if (entry.isFile()) {
        if (ignoreNonProdFiles && isIgnoredFileName(name)) continue;
        files.push({ absPath, relPath });
      }
    }
  }

  visit(rootDir, "");
  files.sort((a, b) => a.relPath.localeCompare(b.relPath));
  return files;
}

/**
 * Reads a file as UTF-8 text. Returns null for unreadable, oversized, or binary files.
 */
export function readTextFile(absPath: string): string | null {
  try {
    const stat = fs.statSync(absPath);
    if (!stat.isFile() || stat.size > MAX_TEXT_FILE_BYTES) {
      return null;
    }
    const buf = fs.readFileSync(absPath);
    if (buf.includes(0)) {
      return null;
    }
    return buf.toString("utf8");
  } catch {
    return null;
  }
}

export function findLineNumber(content: string, charIndex: number): number {
  let line = 1;
  const limit = Math.min(charIndex, content.length);
  for (let i = 0; i < limit; i++) {
    if (content.charCodeAt(i) === 10) {
      line++;
    }
  }
  return line;
}

/**
 * Replaces JS/TS comments with spaces while preserving line numbers and string/template literals.
 */
export function stripJsComments(code: string): string {
  const out: string[] = [];
  let i = 0;
  const len = code.length;

  while (i < len) {
    const ch = code[i];
    const next = code[i + 1];

    // Single-line comment
    if (ch === "/" && next === "/") {
      out.push("  ");
      i += 2;
      while (i < len && code[i] !== "\n") {
        out.push(" ");
        i++;
      }
      continue;
    }

    // Multi-line comment
    if (ch === "/" && next === "*") {
      out.push("  ");
      i += 2;
      while (i < len && !(code[i] === "*" && code[i + 1] === "/")) {
        out.push(code[i] === "\n" ? "\n" : " ");
        i++;
      }
      if (i < len) {
        out.push("  ");
        i += 2;
      }
      continue;
    }

    // Strings & template literals
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      out.push(ch);
      i++;
      while (i < len) {
        const c = code[i] ?? "";
        out.push(c);
        if (c === "\\" && i + 1 < len) {
          out.push(code[i + 1] ?? "");
          i += 2;
          continue;
        }
        i++;
        if (c === quote) break;
      }
      continue;
    }

    out.push(ch ?? "");
    i++;
  }

  return out.join("");
}

/**
 * Replaces SQL comments (-- and block comments) with spaces while preserving line numbers and literals.
 */
export function stripSqlComments(sql: string): string {
  const out: string[] = [];
  let i = 0;
  const len = sql.length;

  while (i < len) {
    const ch = sql[i];
    const next = sql[i + 1];

    if (ch === "-" && next === "-") {
      out.push("  ");
      i += 2;
      while (i < len && sql[i] !== "\n") {
        out.push(" ");
        i++;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      out.push("  ");
      i += 2;
      while (i < len && !(sql[i] === "*" && sql[i + 1] === "/")) {
        out.push(sql[i] === "\n" ? "\n" : " ");
        i++;
      }
      if (i < len) {
        out.push("  ");
        i += 2;
      }
      continue;
    }

    if (ch === "'") {
      out.push(ch);
      i++;
      while (i < len) {
        const c = sql[i] ?? "";
        out.push(c);
        if (c === "'" && sql[i + 1] === "'") {
          out.push("'");
          i += 2;
          continue;
        }
        i++;
        if (c === "'") break;
      }
      continue;
    }

    out.push(ch ?? "");
    i++;
  }

  return out.join("");
}
