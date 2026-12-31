import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY ?? "");

export async function POST(req: Request) {
  const { amount } = await req.json();
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [
      {
        price_data: {
          currency: "usd",
          unit_amount: amount,
          product_data: { name: "Pro Plan" },
        },
        quantity: 1,
      },
    ],
    success_url: "http://localhost:3000/success?success=true",
    cancel_url: "http://localhost:3000/pricing",
  });
  return Response.json({ url: session.url });
}
