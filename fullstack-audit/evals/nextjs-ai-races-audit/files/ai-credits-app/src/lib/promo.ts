import { prisma } from "@/lib/db";

export async function redeemPromoCode(code: string, userId: string) {
  const coupon = await prisma.coupon.findFirst({ where: { code } });
  if (!coupon || coupon.used) {
    throw new Error("Coupon invalid or already used");
  }
  return prisma.coupon.update({
    where: { id: coupon.id },
    data: { used: true, redeemedBy: userId },
  });
}
