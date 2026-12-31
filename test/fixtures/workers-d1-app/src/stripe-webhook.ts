import { verifyStripeSignature } from "./verify-stripe";

interface Env {
  STRIPE_WEBHOOK_SECRET: string;
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const sig = req.headers.get("stripe-signature");
    if (!sig) return new Response("missing signature", { status: 400 });

    const rawBody = await req.text();
    const ok = await verifyStripeSignature(rawBody, sig, env.STRIPE_WEBHOOK_SECRET);
    if (!ok) return new Response("invalid signature", { status: 400 });

    const event = JSON.parse(rawBody) as { id?: string; type?: string };
    if (event.id) {
      // processed_stripe_events lookup would go here
    }
    switch (event.type) {
      case "checkout.session.completed":
        break;
      case "charge.refunded":
        break;
      case "customer.subscription.deleted":
        break;
      default:
        break;
    }
    return new Response(JSON.stringify({ received: true }), { status: 200 });
  },
};
