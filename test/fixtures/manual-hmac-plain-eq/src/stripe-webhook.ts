export default {
  async fetch(req: Request): Promise<Response> {
    const sig = req.headers.get("stripe-signature") ?? "";
    const rawBody = await req.text();
    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode("manual-hmac-secret"),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const signed = await crypto.subtle.sign("HMAC", key, encoder.encode(rawBody));
    const computed = [...new Uint8Array(signed)].map((b) => b.toString(16).padStart(2, "0")).join("");
    if (computed === sig) {
      return new Response("ok", { status: 200 });
    }
    return new Response("bad", { status: 400 });
  },
};
