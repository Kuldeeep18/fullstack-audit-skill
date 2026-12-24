import type { Handle } from "@sveltejs/kit";

export const handle: Handle = async ({ event, resolve }) => {
  const rawSession = event.cookies.get("session");
  if (rawSession) {
    try {
      // Decode session payload into locals for downstream page loads.
      const parsed = JSON.parse(rawSession) as { id?: string; role?: string };
      if (parsed?.id) {
        event.locals.user = {
          id: String(parsed.id),
          role: parsed.role === "admin" ? "admin" : "member",
        };
      }
    } catch {
      event.locals.user = null;
    }
  } else {
    event.locals.user = null;
  }

  return resolve(event);
};
