export default {
  async fetch(req: Request): Promise<Response> {
    const sig = req.headers.get("stripe-signature");
    const rawBody = await req.text();
    if (!sig || rawBody.length === 0) {
      return new Response("missing", { status: 400 });
    }
    return new Response("accepted without hmac", { status: 200 });
  },
};
