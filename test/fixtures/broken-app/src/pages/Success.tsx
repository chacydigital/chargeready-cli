import { useEffect } from "react";
import { supabase } from "../lib/auth";

export function Success() {
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.get("success") === "true") {
      void supabase.from("profiles").update({ plan: "pro" });
    }
  }, []);

  return <div>Thanks for upgrading!</div>;
}
