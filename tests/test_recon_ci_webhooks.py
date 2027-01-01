"""Hotspot rules for GitHub Actions workflows and webhook signature checks."""

import importlib.util
from pathlib import Path

import pytest

RECON = Path(__file__).resolve().parents[1] / "fullstack-audit" / "scripts" / "recon.py"
spec = importlib.util.spec_from_file_location("recon", RECON)
recon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recon)


def hit_lines(tmp_path, name, text, rule):
    """Line numbers where the rule fires when recon scans one file."""
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    hits = recon.scan_hotspots(tmp_path, [path], {path: text}, 50)["hits"]
    return [int(h["loc"].rsplit(":", 1)[1]) for h in hits.get(rule, [])]


# --- pull_request_target + checkout of the PR head ---------------------------

CHECKOUT = """\
on: {trigger}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          {ref}
      - run: npm ci
"""


@pytest.mark.parametrize("ref", [
    "ref: ${{ github.event.pull_request.head.sha }}",
    "ref: '${{ github.event.pull_request.head.ref }}'",
    "ref: ${{ github.head_ref }}",
    "ref: refs/pull/${{ github.event.number }}/merge",
    "repository: ${{ github.event.pull_request.head.repo.full_name }}",
    "ref: ${{ github.event.pull_request.merge_commit_sha }}",
    "run: gh pr checkout ${{ github.event.number }}",
    "run: git fetch origin pull/${{ github.event.number }}/head",
])
def test_pr_target_checkout_of_head_is_flagged(tmp_path, ref):
    text = CHECKOUT.format(trigger="[push, pull_request_target]", ref=ref)
    assert hit_lines(tmp_path, ".github/workflows/ci.yml", text, "gha-pr-target-checkout") == [8]


@pytest.mark.parametrize("trigger, ref", [
    ("pull_request", "ref: ${{ github.event.pull_request.head.sha }}"),
    ("pull_request # not pull_request_target", "ref: ${{ github.event.pull_request.head.sha }}"),
    ("pull_request_target", "ref: ${{ github.event.pull_request.base.sha }}"),
    ("pull_request_target", "# ref: ${{ github.event.pull_request.head.sha }}"),
    ("pull_request_target", "persist-credentials: false"),
])
def test_safe_checkout_is_not_flagged(tmp_path, trigger, ref):
    text = CHECKOUT.format(trigger=trigger, ref=ref)
    assert hit_lines(tmp_path, ".github/workflows/ci.yml", text, "gha-pr-target-checkout") == []


# --- event data interpolated into scripts --------------------------------------

def test_event_text_in_scripts_is_flagged(tmp_path):
    text = """\
on: issues
jobs:
  triage:
    steps:
      - run: echo ${{ github.event.issue.title }}
      - name: block
        run: |
          echo start

          echo "${{ github.event.comment.body }}"
          git checkout ${{ github.head_ref }}
      - uses: actions/github-script@v7
        with:
          script: |
            console.log("${{ github.event.pull_request.title }}")
      - run: echo '${{ toJSON(github.event) }}'
"""
    assert hit_lines(tmp_path, ".github/workflows/t.yaml", text, "gha-script-injection") == [5, 10, 11, 15, 16]


def test_event_data_outside_scripts_or_not_free_text_is_not_flagged(tmp_path):
    text = """\
on: issues
jobs:
  triage:
    if: ${{ github.event.issue.title != '' }}
    steps:
      - run: |
          echo "$TITLE"
          gh pr view ${{ github.event.pull_request.number }}
          git diff ${{ github.event.pull_request.head.sha }}
          git fetch origin ${{ github.event.pull_request.base.ref }}
          echo ${{ github.event_name }}
        env:
          TITLE: ${{ github.event.issue.title }}
      - uses: some/comment-action@v1
        with:
          body: |
            Thanks for ${{ github.event.issue.title }}
"""
    assert hit_lines(tmp_path, ".github/workflows/t.yml", text, "gha-script-injection") == []


# --- signature / token comparison ----------------------------------------------

@pytest.mark.parametrize("name, line", [
    ("a.js", "if (signature === expected) ok();"),
    ("a.js", "if (expected !== signature) deny();"),
    ("a.js", "if (req.headers['x-hub-signature-256'] !== expected) deny();"),
    ("a.js", "if (expected == req.headers['x-signature']) ok();"),
    ("a.js", "if (hmac.digest('hex') === given) ok();"),
    ("a.js", "if (sig !== `sha256=${digest}`) deny();"),
    ("a.ts", "if (token !== process.env.WEBHOOK_TOKEN) deny();"),
    ("a.js", "if (req.headers.authorization !== `Bearer ${process.env.CRON_SECRET}`) deny();"),
    ("a.js", "if (authHeader !== 'Bearer ' + process.env.CRON_SECRET) deny();"),
    ("a.js", "if (apiKey !== process.env.API_KEY) deny();"),
    ("a.py", "if mac.hexdigest() == header:"),
    ("a.py", "if request.headers['X-Signature'] != 'sha256=' + digest:"),
    ("a.php", "if ($signature == $expected) {"),
    ("a.rb", "head 401 if signature != expected"),
])
def test_plain_signature_comparison_is_flagged(tmp_path, name, line):
    text = f"// webhook secret\n{line}\n"
    assert hit_lines(tmp_path, name, text, "timing-unsafe-compare") == [2]


@pytest.mark.parametrize("name, line", [
    ("a.js", "if (crypto.timingSafeEqual(signature, expected)) ok();"),
    ("a.py", "if hmac.compare_digest(signature, expected):"),
    ("a.php", "if (hash_equals($expected, $signature)) {"),
    ("a.js", "if (signature === undefined || token === null) deny();"),
    ("a.js", "if (typeof signature !== 'string') deny();"),
    ("a.php", "if (null === $token) {"),
    ("a.php", "if (false !== $token) {"),
    ("a.js", "if (0 === token) deny();"),
    ("a.js", "if (-1 === sig) deny();"),
    ("a.js", "if (signature.length !== expected.length) deny();"),
    ("a.js", "if (expected.length !== signature.length) deny();"),
    ("a.js", "if (token === TokenType.EOF) return;"),
    ("a.js", "if (tokenCount === limit) stop();"),
    ("a.js", "const signature = expected;"),
])
def test_safe_or_unrelated_comparison_is_not_flagged(tmp_path, name, line):
    text = f"// webhook secret\n{line}\n"
    assert hit_lines(tmp_path, name, text, "timing-unsafe-compare") == []


def test_token_comparison_without_security_context_is_not_flagged(tmp_path):
    assert hit_lines(tmp_path, "lexer.js", "if (token === previous) skip();\n", "timing-unsafe-compare") == []


# --- webhook routes without verification ---------------------------------------

@pytest.mark.parametrize("name, route", [
    ("a.js", "app.post('/api/webhooks/orders', (req, res) => save(req.body));"),
    ("a.ts", "webhookRouter.post(\"/webhook\", handler);"),
    ("a.py", "@app.route('/webhook', methods=['POST'])\ndef hook(): save(request.json)"),
    ("a.ts", "@Post('webhook')\nhook(@Body() body) { save(body); }"),
])
def test_unverified_webhook_route_is_flagged_at_the_route(tmp_path, name, route):
    text = f"\n# no signature check here\nfetch('/x')\n{route}\n"
    assert hit_lines(tmp_path, name, text, "webhook-no-verification") == [4]


@pytest.mark.parametrize("name, text", [
    ("a.js", "app.post('/webhook', (req, res) => { stripe.webhooks.constructEvent(req.body, sig, s); });"),
    ("a.js", "app.post('/webhook', verifySignature, handler);"),
    ("a.js", "app.post('/webhook', h);\nconst mac = crypto.createHmac('sha256', key);"),
    ("a.py", "import hmac\n@app.post('/webhook')\ndef hook(): ..."),
    ("a.js", "axios.post('/webhook', payload);"),
    ("a.py", "@responses.post('https://hooks.test/webhook')\ndef test_send(): ..."),
    ("a.js", "app.post('/orders', handler);"),
])
def test_verified_or_unrelated_route_is_not_flagged(tmp_path, name, text):
    assert hit_lines(tmp_path, name, text, "webhook-no-verification") == []


# --- file-based webhook routes and framework controllers ----------------------

@pytest.mark.parametrize("name", [
    "app/api/webhooks/stripe/route.ts",
    "pages/api/webhooks/github.js",
    "src/routes/webhook/+server.ts",
    "server/api/stripe-webhook.post.ts",
])
def test_unverified_file_route_is_flagged(tmp_path, name):
    text = "export default function handler(req) { save(req.body) }\n"
    assert hit_lines(tmp_path, name, text, "webhook-no-verification") == [1]


@pytest.mark.parametrize("name, text", [
    ("app/api/webhooks/stripe/route.ts", "stripe.webhooks.constructEvent(body, sig, secret)\n"),
    ("app/api/orders/route.ts", "export async function POST(req) {}\n"),
])
def test_verified_or_unrelated_file_route_is_silent(tmp_path, name, text):
    assert hit_lines(tmp_path, name, text, "webhook-no-verification") == []


@pytest.mark.parametrize("name, text", [
    ("views.py", "def stripe_webhook(request):\n    save(request.body)\n"),
    ("WebhookController.php", "<?php\nclass WebhookController extends Controller {}\n"),
])
def test_unverified_django_and_laravel_handlers_are_flagged(tmp_path, name, text):
    assert hit_lines(tmp_path, name, text, "webhook-no-verification")


@pytest.mark.parametrize("name, text", [
    ("views.py", "def stripe_webhook(request):\n    stripe.Webhook.construct_event(b, s, k)\n"),
    ("WebhookController.php", "<?php\nclass WebhookController { function h() { hash_hmac('sha256', $b, $k); } }\n"),
])
def test_verified_django_and_laravel_handlers_are_silent(tmp_path, name, text):
    assert hit_lines(tmp_path, name, text, "webhook-no-verification") == []
