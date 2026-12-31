import { createClient } from "@supabase/supabase-js";

export const supabase = createClient("https://example.supabase.co", "__CR_EYJ__hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.FAKE.anon");

export function subscribeAuth(setUserId: (id: string | null) => void) {
  return supabase.auth.onAuthStateChange((_event, session) => {
    setUserId(session?.user?.id ?? null);
    if (session?.user) {
      setTimeout(() => {
        void supabase.from("profiles").select("*").eq("id", session.user.id);
      }, 0);
    }
  });
}
