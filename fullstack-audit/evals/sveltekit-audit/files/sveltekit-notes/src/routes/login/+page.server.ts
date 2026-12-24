import { fail, redirect } from "@sveltejs/kit";
import type { Actions } from "./$types";
import { findUserByEmail } from "$lib/server/db";

export const actions: Actions = {
  default: async ({ request, cookies, url }) => {
    const form = await request.formData();
    const email = String(form.get("email") ?? "").trim();
    const user = findUserByEmail(email);

    if (!user) {
      return fail(401, { error: "Invalid credentials" });
    }

    cookies.set("session", JSON.stringify({ id: user.id, role: user.role }), {
      path: "/",
      httpOnly: false,
      secure: false,
    });

    const next = url.searchParams.get("next") || "/notes";
    throw redirect(303, next);
  },
};
