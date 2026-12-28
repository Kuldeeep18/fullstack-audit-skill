"""Tests for race-condition / TOCTOU hotspot leads in recon.py (#41)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECON = ROOT / "fullstack-audit" / "scripts" / "recon.py"


def _scan(tmp_path: Path, filename: str, source: str) -> dict:
    """Write a single source file, run recon.py, and return hotspots dict."""
    target = tmp_path / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source, encoding="utf-8")
    out_json = tmp_path / "report.json"
    proc = subprocess.run(
        [sys.executable, str(RECON), str(tmp_path), "--json", str(out_json)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(out_json.read_text(encoding="utf-8"))["hotspots"]


def test_flags_non_atomic_python_balance_update_and_locates_line(tmp_path):
    hotspots = _scan(
        tmp_path,
        "views.py",
        (
            "def withdraw(request, amount):\n"
            "    wallet = Wallet.objects.get(user=request.user)\n"
            "    if wallet.balance < amount:\n"
            "        return HttpResponse(status=400)\n"
            "    wallet.balance -= amount\n"
            "    wallet.save()\n"
        ),
    )
    assert "race-non-atomic-balance" in hotspots
    hit = hotspots["race-non-atomic-balance"]["hits"][0]
    assert hit["loc"] == "views.py:5"
    assert "wallet.balance -= amount" in hit["line"]


def test_flags_non_atomic_js_prisma_credit_update(tmp_path):
    hotspots = _scan(
        tmp_path,
        "credits.ts",
        (
            "export async function spendCredits(userId: string, cost: number) {\n"
            "  const user = await prisma.user.findUnique({ where: { id: userId } });\n"
            "  if (!user || user.credits < cost) throw new Error('insufficient');\n"
            "  return prisma.user.update({\n"
            "    where: { id: userId },\n"
            "    data: { credits: user.credits - cost },\n"
            "  });\n"
            "}\n"
        ),
    )
    assert "race-non-atomic-balance" in hotspots
    hit = hotspots["race-non-atomic-balance"]["hits"][0]
    assert hit["loc"] == "credits.ts:6"


def test_flags_non_atomic_php_balance_update(tmp_path):
    hotspots = _scan(
        tmp_path,
        "WalletController.php",
        (
            "<?php\n"
            "function withdraw($account, $amount) {\n"
            "    if ($account->balance < $amount) return;\n"
            "    $account->balance -= $amount;\n"
            "    $account->save();\n"
            "}\n"
        ),
    )
    assert "race-non-atomic-balance" in hotspots
    assert hotspots["race-non-atomic-balance"]["hits"][0]["loc"] == "WalletController.php:4"


def test_ignores_safe_django_f_expression_and_select_for_update(tmp_path):
    hotspots_f = _scan(
        tmp_path / "f_expr",
        "views.py",
        (
            "from django.db.models import F\n"
            "def withdraw(user_id, amount):\n"
            "    Wallet.objects.filter(user_id=user_id, balance__gte=amount).update(\n"
            "        balance=F('balance') - amount\n"
            "    )\n"
        ),
    )
    assert "race-non-atomic-balance" not in hotspots_f

    hotspots_lock = _scan(
        tmp_path / "for_update",
        "views.py",
        (
            "from django.db import transaction\n"
            "def withdraw(user_id, amount):\n"
            "    with transaction.atomic():\n"
            "        wallet = Wallet.objects.select_for_update().get(user_id=user_id)\n"
            "        wallet.balance -= amount\n"
            "        wallet.save()\n"
        ),
    )
    assert "race-non-atomic-balance" not in hotspots_lock


def test_ignores_safe_atomic_decrement_inc_and_guarded_sql(tmp_path):
    hotspots_prisma = _scan(
        tmp_path / "prisma",
        "credits.ts",
        (
            "await prisma.user.update({\n"
            "  where: { id: userId },\n"
            "  data: { credits: { decrement: cost } },\n"
            "});\n"
        ),
    )
    assert "race-non-atomic-balance" not in hotspots_prisma

    hotspots_mongo = _scan(
        tmp_path / "mongo",
        "wallet.js",
        (
            "await db.wallets.findOneAndUpdate(\n"
            "  { _id: id, balance: { $gte: amount } },\n"
            "  { $inc: { balance: -amount } }\n"
            ");\n"
        ),
    )
    assert "race-non-atomic-balance" not in hotspots_mongo

    hotspots_sql = _scan(
        tmp_path / "sql",
        "wallet.py",
        (
            "def withdraw(cur, user_id, amount):\n"
            "    wallet.balance -= amount\n"
            "    cur.execute('UPDATE wallets SET balance = balance - %s WHERE id = %s AND balance >= %s', (amount, user_id, amount))\n"
        ),
    )
    assert "race-non-atomic-balance" not in hotspots_sql


def test_ignores_pure_in_memory_helper_without_db_write(tmp_path):
    hotspots = _scan(
        tmp_path,
        "format.js",
        (
            "export function previewBalance(summary, fee) {\n"
            "  summary.balance -= fee;\n"
            "  return summary.balance;\n"
            "}\n"
        ),
    )
    assert "race-non-atomic-balance" not in hotspots


def test_flags_non_atomic_coupon_redemption_and_locates_line(tmp_path):
    hotspots = _scan(
        tmp_path,
        "coupons.ts",
        (
            "export async function redeem(code: string) {\n"
            "  const coupon = await db.coupons.findFirst({ where: { code } });\n"
            "  if (!coupon || coupon.used) throw new Error('invalid');\n"
            "  await db.coupons.update({ where: { id: coupon.id }, data: { used: true } });\n"
            "}\n"
        ),
    )
    assert "race-coupon-redeem-toctou" in hotspots
    hit = hotspots["race-coupon-redeem-toctou"]["hits"][0]
    assert hit["loc"] == "coupons.ts:4"


def test_ignores_safe_coupon_redemption_with_lock_or_conflict_guard(tmp_path):
    hotspots_where = _scan(
        tmp_path / "where",
        "coupons.py",
        (
            "def redeem(cur, code):\n"
            "    if coupon.used:\n"
            "        raise ValueError('used')\n"
            "    cur.execute('UPDATE coupons SET used = true WHERE code = %s AND used = false', (code,))\n"
        ),
    )
    assert "race-coupon-redeem-toctou" not in hotspots_where

    hotspots_unique = _scan(
        tmp_path / "unique",
        "coupons.py",
        (
            "def redeem(coupon):\n"
            "    if coupon.is_used:\n"
            "        return False\n"
            "    try:\n"
            "        Redemption.objects.create(coupon=coupon)\n"
            "        coupon.is_used = True\n"
            "    except IntegrityError:\n"
            "        return False\n"
        ),
    )
    assert "race-coupon-redeem-toctou" not in hotspots_unique


def test_checklist_and_verification_docs_cover_concurrency_and_proofs():
    checklist = (ROOT / "fullstack-audit" / "references" / "security-checklist.md").read_text(encoding="utf-8")
    verification = (ROOT / "fullstack-audit" / "references" / "verification-and-severity.md").read_text(encoding="utf-8")

    assert "## 12. Concurrency, races, and business logic" in checklist
    assert "SELECT ... FOR UPDATE" in checklist
    assert "Promise.all" in checklist
    assert "Promise.all" in verification
    assert "asyncio.gather" in verification
