import { json } from "@sveltejs/kit";
import type { RequestHandler } from "./$types";
import { deleteNoteById } from "$lib/server/db";

export const DELETE: RequestHandler = async ({ params }) => {
  const deleted = deleteNoteById(params.id);
  if (!deleted) {
    return json({ error: "Not found" }, { status: 404 });
  }
  return json({ deleted: params.id });
};
