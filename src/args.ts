import { isSeverity, type Severity } from "./types.js";

export type OutputFormat = "text" | "json";

export interface ParsedArgs {
  mode: "check" | "help" | "version";
  dir: string;
  domain?: string;
  format: OutputFormat;
  failOn: Severity;
  only?: string[];
  skip?: string[];
  noColor: boolean;
}

export class CliUsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CliUsageError";
  }
}

export const USAGE_TEXT = `Usage: chargeready check [dir] [options]

Commands:
  check [dir]            Run pre-live Stripe & Supabase checks (default dir: ".")

Options:
  --dir <path>           Target project directory (default: ".")
  --domain <host>        Run CR-DNS-01 SPF/DMARC/DKIM check via public DoH
  --format <text|json>   Output format (default: "text")
  --ci                   Alias for --fail-on high (if both passed, --fail-on wins)
  --fail-on <severity>   Minimum severity to exit 1: critical|high|medium|low (default: high)
  --only <ids>           Comma-separated check IDs (e.g. CR-ENV-01,CR-SUPA-01)
  --skip <ids>           Comma-separated check IDs to skip
  --no-color             Disable ANSI colors (also respects NO_COLOR env var)
  --version, -v          Print version
  --help, -h             Print usage
`;

function parseIdList(raw: string, flagName: string): string[] {
  const ids = raw
    .split(",")
    .map((s) => s.trim().toUpperCase())
    .filter((s) => s.length > 0);
  if (ids.length === 0) {
    throw new CliUsageError(`${flagName} requires at least one check ID.`);
  }
  return ids;
}

export function parseArgs(
  argv: string[],
  knownCheckIds?: ReadonlySet<string>,
): ParsedArgs {
  if (argv.length === 0) {
    return {
      mode: "help",
      dir: ".",
      format: "text",
      failOn: "high",
      noColor: false,
    };
  }

  let i = 0;
  const first = argv[0] ?? "";
  if (first === "--help" || first === "-h") {
    return { mode: "help", dir: ".", format: "text", failOn: "high", noColor: false };
  }
  if (first === "--version" || first === "-v") {
    return { mode: "version", dir: ".", format: "text", failOn: "high", noColor: false };
  }

  if (first !== "check") {
    throw new CliUsageError(`Unknown command "${first}". Expected "check".`);
  }
  i = 1;

  let dir = ".";
  let dirSetFromPositional = false;
  let dirSetFromFlag = false;
  let domain: string | undefined;
  let format: OutputFormat = "text";
  let explicitFailOn: Severity | undefined;
  let ciFlag = false;
  let only: string[] | undefined;
  let skip: string[] | undefined;
  let noColor = false;

  while (i < argv.length) {
    const token = argv[i] ?? "";

    if (token === "--help" || token === "-h") {
      return { mode: "help", dir: ".", format: "text", failOn: "high", noColor: false };
    }
    if (token === "--version" || token === "-v") {
      return { mode: "version", dir: ".", format: "text", failOn: "high", noColor: false };
    }

    if (token === "--ci") {
      ciFlag = true;
      i++;
      continue;
    }

    if (token === "--no-color") {
      noColor = true;
      i++;
      continue;
    }

    if (token.startsWith("--")) {
      const eqIdx = token.indexOf("=");
      const flag = eqIdx !== -1 ? token.slice(0, eqIdx) : token;
      const valueFlags = new Set([
        "--dir",
        "--domain",
        "--format",
        "--fail-on",
        "--only",
        "--skip",
      ]);

      if (!valueFlags.has(flag)) {
        throw new CliUsageError(`Unknown option "${flag}".`);
      }

      let value: string | undefined;
      if (eqIdx !== -1) {
        value = token.slice(eqIdx + 1);
      } else {
        const next = argv[i + 1];
        if (next === undefined || next.startsWith("-")) {
          throw new CliUsageError(`Option ${flag} requires a value.`);
        }
        value = next;
        i++;
      }

      switch (flag) {
        case "--dir":
          if (!value) throw new CliUsageError("--dir requires a non-empty path.");
          dir = value;
          dirSetFromFlag = true;
          break;
        case "--domain":
          if (!value) throw new CliUsageError("--domain requires a hostname.");
          domain = value.trim();
          break;
        case "--format":
          if (value !== "text" && value !== "json") {
            throw new CliUsageError(
              `Invalid --format "${value}". Expected "text" or "json".`,
            );
          }
          format = value;
          break;
        case "--fail-on": {
          const lower = value.toLowerCase();
          if (!isSeverity(lower)) {
            throw new CliUsageError(
              `Invalid --fail-on "${value}". Expected critical|high|medium|low.`,
            );
          }
          explicitFailOn = lower;
          break;
        }
        case "--only":
          only = parseIdList(value, "--only");
          break;
        case "--skip":
          skip = parseIdList(value, "--skip");
          break;
        default:
          throw new CliUsageError(`Unknown option "${flag}".`);
      }

      i++;
      continue;
    }

    if (token.startsWith("-")) {
      throw new CliUsageError(`Unknown option "${token}".`);
    }

    if (dirSetFromPositional) {
      throw new CliUsageError(`Unexpected positional argument "${token}".`);
    }
    dir = token;
    dirSetFromPositional = true;
    i++;
  }

  if (dirSetFromPositional && dirSetFromFlag) {
    throw new CliUsageError("Pass target directory either positionally or with --dir, not both.");
  }

  if (knownCheckIds && only) {
    const unknown = only.filter((id) => !knownCheckIds.has(id));
    if (unknown.length > 0) {
      throw new CliUsageError(`Unknown check ID(s) in --only: ${unknown.join(", ")}.`);
    }
  }

  const failOn: Severity = explicitFailOn ?? (ciFlag ? "high" : "high");

  const parsed: ParsedArgs = {
    mode: "check",
    dir,
    format,
    failOn,
    noColor,
  };
  if (domain !== undefined) parsed.domain = domain;
  if (only !== undefined) parsed.only = only;
  if (skip !== undefined) parsed.skip = skip;
  return parsed;
}
