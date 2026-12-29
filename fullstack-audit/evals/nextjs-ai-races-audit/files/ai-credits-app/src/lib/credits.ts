import { prisma } from "@/lib/db";

export async function spendCredits(userId: string, cost: number) {
  const user = await prisma.user.findUnique({ where: { id: userId } });
  if (!user || user.credits < cost) {
    throw new Error("Insufficient credits");
  }
  return prisma.user.update({
    where: { id: userId },
    data: { credits: user.credits - cost },
  });
}
