<script lang="ts">
  export let data: {
    notes: Array<{
      id: string;
      title: string;
      bodyHtml: string;
    }>;
  };
</script>

<section>
  <h1>My Notes</h1>
  <form method="POST" action="?/create">
    <label for="title">Title</label>
    <input id="title" name="title" required />
    <label for="bodyHtml">Note HTML</label>
    <textarea id="bodyHtml" name="bodyHtml"></textarea>
    <button type="submit">Save note</button>
  </form>

  {#each data.notes as note (note.id)}
    <article>
      <h2>{note.title}</h2>
      <div class="note-body">{@html note.bodyHtml}</div>
    </article>
  {/each}
</section>
