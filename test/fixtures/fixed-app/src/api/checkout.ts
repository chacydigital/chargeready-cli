import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY ?? "");

const PRICE_IDS: Record<string, string> = {
  pro: "price_FAKELivePro123456",
};

export async function POST(req: Request) {
  const { planId } = await req.json();
  const priceId = PRICE_IDS[planId];
  if (!priceId) {
    return Response.json({ error: "Invalid plan" }, { status: 400 });
  }
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [{ price: priceId, quantity: 1 }],
    success_url: "https://app.example.com/success?session_id={CHECKOUT_SESSION_ID}",
    cancel_url: "https://app.example.com/pricing",
  });
  return Response.json({ url: session.url });
}
