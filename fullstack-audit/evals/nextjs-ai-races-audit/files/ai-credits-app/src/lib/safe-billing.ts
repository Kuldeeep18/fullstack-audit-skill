import { prisma } from "@/lib/db";

export async function spendCreditsAtomic(userId: string, cost: number) {
  const result = await prisma.user.updateMany({
    where: { id: userId, credits: { gte: cost } },
    data: { credits: { decrement: cost } },
  });
  if (result.count === 0) {
    throw new Error("Insufficient credits");
  }
  return result;
}

export async function redeemPromoAtomic(code: string, userId: string) {
  try {
    return await prisma.couponRedemption.create({
      data: { code, userId },
    });
  } catch (err) {
    throw new Error("Coupon already redeemed", { cause: err });
  }
}
