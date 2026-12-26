
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  const respond = (data: unknown, status = 200) =>
    new Response(JSON.stringify(data), {
      status,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });

  try {
    if (req.method !== "POST") {
      return respond({ error: "Method not allowed" }, 405);
    }

    const url = Deno.env.get("SUPABASE_URL")!;
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY")!;
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;

    const authorization = req.headers.get("Authorization");
    if (!authorization) {
      return respond({ error: "Brak autoryzacji" }, 401);
    }

    const admin = createClient(url, serviceKey);

    const caller = createClient(url, anonKey, {
      global: { headers: { Authorization: authorization } },
    });

    const { data: userData, error: userError } =
      await caller.auth.getUser();

    if (userError || !userData.user) {
      return respond({ error: "Nieprawidłowa sesja" }, 401);
    }

    // Uprawnienia administratora sprawdzane po stronie serwera.
    const { data: profile } = await admin
      .from("profiles")
      .select("role")
      .eq("id", userData.user.id)
      .single();

    if (profile?.role !== "admin") {
      return respond({ error: "Brak uprawnień administratora" }, 403);
    }

    const { email, password, callsign, rank } = await req.json();

    if (
      typeof email !== "string" ||
      !email.includes("@") ||
      typeof password !== "string" ||
      password.length < 10 ||
      typeof callsign !== "string" ||
      typeof rank !== "string"
    ) {
      return respond({ error: "Nieprawidłowe dane agenta" }, 400);
    }

    const { data, error } = await admin.auth.admin.createUser({
      email,
      password,
      email_confirm: true,
      user_metadata: {
        callsign,
        rank,
      },
    });

    if (error) {
      return respond({ error: error.message }, 400);
    }

    const { error: profileError } = await admin
      .from("profiles")
      .insert({
        id: data.user.id,
        callsign,
        rank,
        role: "agent",
      });

    if (profileError) {
      await admin.auth.admin.deleteUser(data.user.id);
      return respond({ error: "Nie udało się utworzyć profilu" }, 500);
    }

    return respond({
      success: true,
      message: "Konto agenta zostało utworzone",
      agent: {
        id: data.user.id,
        email,
        callsign,
        rank,
      },
    });
  } catch {
    return respond({ error: "Błąd serwera" }, 500);
  }
});
