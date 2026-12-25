import { redirect } from "@sveltejs/kit";
import type { LayoutServerLoad } from "./$types";

export const load: LayoutServerLoad = async ({ locals, url }) => {
  // Layout guard only runs for page loads, not sibling +server.ts API endpoints.
  if (!locals.user && url.pathname.startsWith("/notes")) {
    throw redirect(302, `/login?next=${encodeURIComponent(url.pathname)}`);
  }

  return {
    user: locals.user,
  };
};
