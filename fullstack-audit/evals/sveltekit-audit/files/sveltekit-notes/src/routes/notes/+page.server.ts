import { fail } from "@sveltejs/kit";
import type { Actions, PageServerLoad } from "./$types";
import { createNote, listUserNotes } from "$lib/server/db";

export const load: PageServerLoad = async ({ locals }) => {
  if (!locals.user) {
    return { notes: [] };
  }

  const notes = listUserNotes(locals.user.id);
  return { notes };
};

export const actions: Actions = {
  create: async ({ request, locals }) => {
    if (!locals.user) {
      return fail(401, { error: "Unauthorized" });
    }

    const form = await request.formData();
    const title = String(form.get("title") ?? "").trim();
    const bodyHtml = String(form.get("bodyHtml") ?? "");

    if (!title) {
      return fail(400, { error: "Title is required" });
    }

    const note = createNote(locals.user.id, title, bodyHtml);
    return { created: note.id };
  },
};
