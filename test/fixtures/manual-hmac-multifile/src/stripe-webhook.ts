import { signDownloadLink, verifyStripeSignature } from "./sign-helper";

export default {
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname === "/download") {
      const key = url.searchParams.get("key") ?? "";
      const token = await signDownloadLink("download-secret", key);
      return new Response(token, { status: 200 });
    }

    const sig = req.headers.get("stripe-signature") ?? "";
    const rawBody = await req.text();
    const ok = await verifyStripeSignature(rawBody, sig, "manual-hmac-secret");
    if (!ok) return new Response("invalid signature", { status: 400 });
    return new Response(JSON.stringify({ received: true }), { status: 200 });
  },
};
