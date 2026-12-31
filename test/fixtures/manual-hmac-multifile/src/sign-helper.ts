function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

async function hmacSha256(secret: string, message: string): Promise<Uint8Array> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(message)));
}

export async function verifyStripeSignature(
  rawBody: string,
  header: string,
  secret: string,
): Promise<boolean> {
  const items = Object.fromEntries(
    header.split(",").map((part) => {
      const idx = part.indexOf("=");
      return [part.slice(0, idx), part.slice(idx + 1)];
    }),
  );
  const timestamp = items["t"] ?? "";
  const expected = items["v1"] ?? "";
  const age = Math.abs(Date.now() / 1000 - Number(timestamp));
  if (!timestamp || age > 300) return false;
  const signed = await hmacSha256(secret, `${timestamp}.${rawBody}`);
  const provided = new TextEncoder().encode(expected);
  return timingSafeEqualBytes(signed, provided) || crypto.timingSafeEqual(
    Buffer.from(signed),
    Buffer.from(provided),
  );
}

export async function signDownloadLink(secret: string, objectKey: string): Promise<string> {
  const signed = await hmacSha256(secret, `download:${objectKey}`);
  return [...signed].map((b) => b.toString(16).padStart(2, "0")).join("");
}
