function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export default {
  async fetch(req: Request): Promise<Response> {
    const sig = req.headers.get("stripe-signature") ?? "";
    const rawBody = await req.text();
    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode("secret"),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const signed = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(rawBody)));
    const provided = encoder.encode(sig);
    if (!timingSafeEqualBytes(signed, provided)) {
      return new Response("bad", { status: 400 });
    }
    return new Response("ok", { status: 200 });
  },
};
