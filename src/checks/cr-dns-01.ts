import { redactSecrets } from "../redactor.js";
import type { CheckContext, CheckPlugin, CheckResult, FetchLike, Finding } from "../types.js";

const DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query";
const DKIM_SELECTORS = ["resend", "google", "s1"] as const;
const DOMAIN_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

interface DohAnswer {
  type?: number;
  data?: string;
}

interface DohResponse {
  Status?: number;
  Answer?: DohAnswer[];
}

function unquoteTxtData(raw: string): string {
  // DoH TXT answers may look like `"v=spf1 include:_spf.google.com ~all"` or split chunks `"a" "b"`
  const chunks: string[] = [];
  const chunkRe = /"((?:[^"\\]|\\.)*)"/g;
  let m: RegExpExecArray | null;
  while ((m = chunkRe.exec(raw)) !== null) {
    chunks.push(m[1] ?? "");
  }
  if (chunks.length > 0) {
    return chunks.join("");
  }
  return raw.trim();
}

async function queryTxtRecords(fetchFn: FetchLike, host: string): Promise<string[]> {
  const url = `${DOH_ENDPOINT}?name=${encodeURIComponent(host)}&type=TXT`;
  const res = await fetchFn(url, {
    headers: { Accept: "application/dns-json" },
  });
  if (!res.ok) {
    throw new Error(`DoH query failed for ${host}: HTTP ${res.status}`);
  }
  const body = (await res.json()) as DohResponse;
  if (!Array.isArray(body.Answer)) {
    return [];
  }
  return body.Answer.filter((a) => a.type === 16 && typeof a.data === "string").map((a) =>
    unquoteTxtData(a.data ?? ""),
  );
}

export const crDns01: CheckPlugin = {
  id: "CR-DNS-01",
  title: "SPF, DMARC, and DKIM DNS records configured for sending domain",
  tier: "free",
  async run(ctx: CheckContext): Promise<CheckResult> {
    if (!ctx.domain || ctx.domain.trim() === "") {
      return {
        checkId: "CR-DNS-01",
        status: "skip",
        findings: [],
        skipReason: "Skipped (pass --domain yourdomain.com to check SPF/DMARC/DKIM)",
      };
    }

    const domain = ctx.domain.trim().toLowerCase().replace(/\.$/, "");
    if (!DOMAIN_RE.test(domain)) {
      return {
        checkId: "CR-DNS-01",
        status: "fail",
        findings: [
          {
            checkId: "CR-DNS-01",
            severity: "medium",
            title: "Invalid domain supplied for DNS check",
            detail: redactSecrets(domain),
            doc: "https://supabase.com/docs/guides/auth/auth-smtp",
          },
        ],
      };
    }

    const fetchFn = ctx.fetch ?? globalThis.fetch;
    const findings: Finding[] = [];

    try {
      const spfRecords = await queryTxtRecords(fetchFn, domain);
      const hasSpf = spfRecords.some((r) => /\bv=spf1\b/i.test(r));
      if (!hasSpf) {
        findings.push({
          checkId: "CR-DNS-01",
          severity: "medium",
          title: "Missing SPF TXT record on sending domain",
          detail: `no v=spf1 record found on ${domain}`,
          impact: "Auth and receipt emails are more likely to land in spam or be rejected.",
          doc: "https://supabase.com/docs/guides/auth/auth-smtp",
        });
      }

      const dmarcHost = `_dmarc.${domain}`;
      const dmarcRecords = await queryTxtRecords(fetchFn, dmarcHost);
      const hasDmarc = dmarcRecords.some((r) => /\bv=DMARC1\b/i.test(r));
      if (!hasDmarc) {
        findings.push({
          checkId: "CR-DNS-01",
          severity: "medium",
          title: "Missing DMARC TXT record on sending domain",
          detail: `no v=DMARC1 record found on ${dmarcHost}`,
          impact: "Receiving mail providers may distrust or quarantine emails from your domain.",
          doc: "https://supabase.com/docs/guides/auth/auth-smtp",
        });
      }

      let foundDkim = false;
      for (const selector of DKIM_SELECTORS) {
        const dkimHost = `${selector}._domainkey.${domain}`;
        const records = await queryTxtRecords(fetchFn, dkimHost);
        if (records.some((r) => /\bv=DKIM1\b/i.test(r) || /\bp=[A-Za-z0-9+/=]{8,}/.test(r))) {
          foundDkim = true;
          break;
        }
      }

      if (!foundDkim) {
        findings.push({
          checkId: "CR-DNS-01",
          severity: "medium",
          title: "DKIM record not found on common selectors",
          detail: `checked ${DKIM_SELECTORS.map((s) => `${s}._domainkey.${domain}`).join(", ")} (verify in your SMTP provider)`,
          impact:
            "Custom DKIM selectors may differ; confirm DKIM signing is enabled in your SMTP provider.",
          doc: "https://supabase.com/docs/guides/auth/auth-smtp",
        });
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      findings.push({
        checkId: "CR-DNS-01",
        severity: "medium",
        title: "DNS-over-HTTPS lookup failed",
        detail: redactSecrets(msg),
        doc: "https://supabase.com/docs/guides/auth/auth-smtp",
      });
    }

    return {
      checkId: "CR-DNS-01",
      status: findings.length > 0 ? "fail" : "pass",
      findings,
    };
  },
};
