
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

    // Sprawdzenie uprawnień administratora.
    const { data: profile, error: profileError } = await admin
      .from("profiles")
      .select("role")
      .eq("id", userData.user.id)
      .single();

    if (profileError || profile?.role !== "admin") {
      return respond({ error: "Brak uprawnień administratora" }, 403);
    }

    const { agentId } = await req.json();

    if (
      typeof agentId !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(agentId)
    ) {
      return respond({ error: "Nieprawidłowe ID agenta" }, 400);
    }

    if (agentId === userData.user.id) {
      return respond({ error: "Nie możesz usunąć własnego konta" }, 400);
    }

    const { data: target, error: targetError } = await admin
      .from("profiles")
      .select("id, role")
      .eq("id", agentId)
      .single();

    if (targetError || !target || target.role !== "agent") {
      return respond({ error: "Nie znaleziono konta agenta" }, 404);
    }

    const { error } = await admin.auth.admin.deleteUser(agentId);

    if (error) {
      return respond({ error: error.message }, 400);
    }

    return respond({
      success: true,
      message: "Konto agenta zostało usunięte",
    });
  } catch {
    return respond({ error: "Błąd serwera" }, 500);
  }
});
