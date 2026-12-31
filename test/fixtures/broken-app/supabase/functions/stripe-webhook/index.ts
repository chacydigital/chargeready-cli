import Stripe from "npm:stripe@14";

const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!);

Deno.serve(async (req) => {
  const body = await req.json();
  if (body.type === "checkout.session.completed") {
    console.log("Fulfilling order without signature check:", body.data?.object?.id);
  }
  return new Response(JSON.stringify({ received: true }), { status: 200 });
});
