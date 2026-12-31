import { createClient } from "@supabase/supabase-js";

export const supabase = createClient("https://example.supabase.co", "__CR_EYJ__hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.FAKE.anon");

export function subscribeAuth() {
  return supabase.auth.onAuthStateChange(async (_event, session) => {
    if (session?.user) {
      await supabase.from("profiles").select("*").eq("id", session.user.id);
    }
  });
}
