import { useEffect, useState } from "react";
import { supabase } from "../lib/auth";

export function Success() {
  const [status, setStatus] = useState("checking");

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const sessionId = params.get("session_id");
    if (!sessionId) return;

    let active = true;
    const poll = async () => {
      const { data } = await supabase.from("profiles").select("plan").maybeSingle();
      if (active && data?.plan === "pro") {
        setStatus("confirmed");
      }
    };
    void poll();
    return () => {
      active = false;
    };
  }, []);

  return <div>Order status: {status}</div>;
}
