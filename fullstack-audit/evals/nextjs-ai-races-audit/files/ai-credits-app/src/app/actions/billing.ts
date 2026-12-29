"use server";

import { prisma } from "@/lib/db";

export async function upgradePlanAction(userId: string, plan: string) {
  await prisma.user.update({
    where: { id: userId },
    data: { plan },
  });
  return { ok: true };
}
