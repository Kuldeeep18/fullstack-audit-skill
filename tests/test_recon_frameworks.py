"""SvelteKit / Nuxt / Remix coverage for fullstack-audit/scripts/recon.py.

Builds a tiny synthetic app per framework in tmp_path and checks the route
inventory and the framework hotspot rules. Run: python -m pytest tests/
"""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RECON = ROOT / "fullstack-audit" / "scripts" / "recon.py"


def load_recon():
    spec = importlib.util.spec_from_file_location("recon", RECON)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def scan(root: Path):
    recon = load_recon()
    files = list(recon.walk(root))
    texts = {p: recon.read_text(p) for p in files}
    routes = recon.find_routes(root, files, texts)
    hotspots = recon.scan_hotspots(root, files, texts, max_per_rule=30)
    return recon, routes, hotspots


def make_sample(root: Path) -> None:
    write(root, "package.json", json.dumps({
        "name": "sample",
        "dependencies": {
            "@remix-run/node": "^2.0.0",
            "@sveltejs/kit": "^2.0.0",
            "nuxt": "^3.0.0",
        },
    }))
    # Remix: loader + action + component, and an index page
    write(root, "app/routes/notes.$id.tsx",
          'import { json, redirect } from "@remix-run/node";\n'
          "export async function loader({ params }) { return json({ id: params.id }); }\n"
          'export async function action({ request }) {\n'
          "  const f = await request.formData();\n"
          '  return redirect(String(f.get("next")));\n'
          "}\n"
          "export default function Note() { return null; }\n")
    write(root, "app/routes/_index.tsx",
          "export default function Index() { return null; }\n")
    write(root, "app/routes/api.health.tsx",
          'import { json } from "@remix-run/node";\n'
          "export async function loader() { return json({ ok: true }); }\n")
    # SvelteKit: page + actions + hooks, CSRF origin check disabled
    write(root, "src/routes/admin/+page.svelte",
          "<script>export let data;</script>\n<div>{@html data.bio}</div>\n")
    write(root, "src/routes/admin/+page.server.ts",
          "export const actions = { delete: async () => ({ ok: true }) };\n")
    write(root, "src/hooks.server.ts",
          "export async function handle({ event, resolve }) { return resolve(event); }\n")
    write(root, "svelte.config.js",
          "export default { kit: { csrf: { checkOrigin: false } } };\n")
    # Nuxt: method-suffixed API route, middleware, app/pages, public secret
    write(root, "server/api/users.get.ts",
          "export default defineEventHandler(async () => ({ users: [] }));\n")
    write(root, "server/middleware/auth.ts",
          "export default defineEventHandler((event) => {});\n")
    write(root, "app/pages/index.vue",
          '<template><div v-html="bio"></div></template>\n')
    write(root, "nuxt.config.ts",
          "export default defineNuxtConfig({\n"
          "  runtimeConfig: { public: { apiSecret: process.env.API_SECRET } },\n"
          "});\n")


def test_stack_names_all_three_frameworks(tmp_path):
    make_sample(tmp_path)
    recon = load_recon()
    files = list(recon.walk(tmp_path))
    stack = recon.detect_stack(tmp_path, files)
    for label in ("Remix", "SvelteKit", "Nuxt"):
        assert label in stack["technologies"]


def test_remix_loader_action_routes_are_inventoried(tmp_path):
    make_sample(tmp_path)
    _, routes, _ = scan(tmp_path)
    remix = [r for r in routes["backend"] if r["kind"] == "remix loader/action"]
    by_route = {r["route"]: r for r in remix}
    assert by_route["/notes/:id"]["methods"] == ["GET (loader)", "POST (action)"]
    # resource route: loader only, and no page entry for it
    assert by_route["/api/health"]["methods"] == ["GET (loader)"]
    page_routes = {p["route"] for p in routes["pages"]}
    assert "/" in page_routes  # _index
    assert "/api/health" not in page_routes


def test_remix_route_naming_conventions():
    recon = load_recon()
    assert recon.remix_route("app/routes/_index.tsx") == "/"
    assert recon.remix_route("app/routes/notes.$id.tsx") == "/notes/:id"
    assert recon.remix_route("app/routes/_auth.login.tsx") == "/login"
    assert recon.remix_route("app/routes/files.$.tsx") == "/files/*"
    assert recon.remix_route("app/routes/sitemap[.]xml.tsx") == "/sitemap.xml"
    # folder convention, optional segment, escaped literals
    assert recon.remix_route("app/routes/notes.$id/route.tsx") == "/notes/:id"
    assert recon.remix_route("app/routes/($lang).about.tsx") == "/:lang/about"
    assert recon.remix_route("app/routes/price[$].tsx") == "/price$"
    assert recon.remix_route("app/routes/[_]hidden.tsx") == "/_hidden"


def test_sveltekit_and_nuxt_routes_are_inventoried(tmp_path):
    make_sample(tmp_path)
    _, routes, _ = scan(tmp_path)
    kinds = {(r["kind"], r["route"]) for r in routes["backend"]}
    assert ("sveltekit load/actions", "/admin") in kinds
    assert ("sveltekit hooks", "/*") in kinds
    assert ("nuxt/nitro middleware", "/*") in kinds
    # method suffix is stripped from the URL
    assert ("nuxt/nitro server route", "/api/users") in kinds
    page_routes = {p["route"] for p in routes["pages"]}
    assert "/admin" in page_routes  # +page.svelte
    assert "/" in page_routes  # Nuxt app/pages/index.vue


def test_framework_hotspots_fire(tmp_path):
    make_sample(tmp_path)
    _, _, hotspots = scan(tmp_path)
    counts = hotspots["counts"]
    assert counts["sveltekit-csrf-off"] == 1
    assert counts["nuxt-public-runtime-secret"] == 1
    assert counts["remix-open-redirect"] == 1
    assert counts["xss-framework-raw"] == 2  # {@html} and v-html


def test_safe_counterparts_do_not_fire(tmp_path):
    write(tmp_path, "svelte.config.js",
          "export default { kit: { csrf: { checkOrigin: true } } };\n")
    write(tmp_path, "nuxt.config.ts",
          "export default defineNuxtConfig({\n"
          "  runtimeConfig: { apiSecret: process.env.API_SECRET,\n"
          "                   public: { apiBase: '/api' } },\n"
          "});\n")
    write(tmp_path, "app/routes/login.tsx",
          'import { redirect } from "@remix-run/node";\n'
          'export async function action() { return redirect("/dashboard"); }\n')
    _, _, hotspots = scan(tmp_path)
    counts = hotspots["counts"]
    assert counts["sveltekit-csrf-off"] == 0
    assert counts["nuxt-public-runtime-secret"] == 0
    assert counts["remix-open-redirect"] == 0


def test_stack_reference_exists_and_is_linked():
    ref = ROOT / "fullstack-audit" / "references" / "stacks" / "sveltekit-nuxt-remix.md"
    assert ref.is_file()
    text = ref.read_text(encoding="utf-8")
    for trap in ("{@html}", "v-html", "checkOrigin", "runtimeConfig.public",
                 "layout", "false positives"):
        assert trap.lower() in text.lower()
    skill = (ROOT / "fullstack-audit" / "SKILL.md").read_text(encoding="utf-8")
    assert "references/stacks/sveltekit-nuxt-remix.md" in skill


def test_multiline_nuxt_public_runtime_secret_reports_secret_line(tmp_path):
    write(tmp_path, "nuxt.config.ts",
          "export default defineNuxtConfig({\n"
          "  runtimeConfig: {\n"
          "    public: {\n"
          "      apiBase: '/api',\n"
          "      nested: { flag: true },\n"
          "      apiSecret: process.env.API_SECRET,\n"
          "    },\n"
          "  },\n"
          "});\n")
    _, _, hotspots = scan(tmp_path)
    hits = hotspots["hits"]["nuxt-public-runtime-secret"]
    assert len(hits) == 1
    assert hits[0]["loc"].endswith(":6")
    assert "apiSecret:" in hits[0]["line"]


def test_astro_set_html_and_vue_dom_url_sinks_and_safe_counterparts(tmp_path):
    write(tmp_path, "src/pages/bio.astro",
          "---\nconst html = '<b>hi</b>';\n---\n<div set:html={html}></div>\n")
    write(tmp_path, "src/components/Link.vue",
          '<template>\n'
          '  <a :href="userUrl">u</a>\n'
          '  <a v-bind:href="redirectLink">r</a>\n'
          '  <img :src="avatarUrl" />\n'
          '  <a :href="\'/safe-static\'">ok</a>\n'
          '</template>\n')
    write(tmp_path, "src/dom.js",
          "el.href = userUrl;\n"
          "el.setAttribute('href', redirectUrl);\n"
          "el.href = '/docs';\n"
          "el.setAttribute('href', 'https://example.com');\n")
    _, _, hotspots = scan(tmp_path)
    counts = hotspots["counts"]
    assert counts["xss-framework-raw"] == 1
    assert counts["xss-js-url"] == 5


def test_client_price_destructuring_positive_and_negative(tmp_path):
    write(tmp_path, "routes/checkout.js",
          "export async function post(req) {\n"
          "  const { price, amount, total } = req.body;\n"
          "  const { discount } = await readBody(event);\n"
          "  const { unitPrice: unit } = await request.json();\n"
          "  const { price: catalogPrice } = catalogItem;\n"
          "}\n")
    _, _, hotspots = scan(tmp_path)
    hits = hotspots["hits"]["client-price"]
    assert [h["loc"].split(":")[-1] for h in hits] == ["2", "3", "4"]
