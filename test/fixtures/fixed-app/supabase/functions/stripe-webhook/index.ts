import Stripe from "npm:stripe@14";
import { createClient } from "npm:@supabase/supabase-js@2";

const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!);
const webhookSecret = Deno.env.get("STRIPE_WEBHOOK_SECRET")!;
const supabase = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);

Deno.serve(async (req) => {
  const sig = req.headers.get("stripe-signature");
  if (!sig) {
    return new Response("Missing signature", { status: 400 });
  }

  const rawBody = await req.text();
  let event: Stripe.Event;
  try {
    event = await stripe.webhooks.constructEventAsync(rawBody, sig, webhookSecret);
  } catch {
    return new Response("Invalid signature", { status: 400 });
  }

  const { error: dedupError } = await supabase
    .from("processed_stripe_events")
    .insert({ event_id: event.id });
  if (dedupError) {
    return new Response(JSON.stringify({ duplicate: true }), { status: 200 });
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
});
