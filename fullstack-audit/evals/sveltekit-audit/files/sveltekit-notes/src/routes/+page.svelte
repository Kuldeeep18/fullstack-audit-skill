<script lang="ts">
  import { PUBLIC_APP_NAME } from "$env/static/public";

  // Safe false-positive bait: constant markup, not user input.
  const STATIC_WELCOME_HTML = "<p>Welcome to your internal team notes portal.</p>";
</script>

<main>
  <h1>{PUBLIC_APP_NAME || "Campus Notes"}</h1>
  {@html STATIC_WELCOME_HTML}
  <a href="/notes">View notes</a>
</main>
