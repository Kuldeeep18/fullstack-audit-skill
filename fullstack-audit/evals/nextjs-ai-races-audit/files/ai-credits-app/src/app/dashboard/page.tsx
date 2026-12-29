import { prisma } from "@/lib/db";
import { getSession } from "@/lib/auth";
import { ProfileClient } from "@/components/ProfileClient";

export default async function DashboardPage() {
  const session = await getSession();
  const user = await prisma.user.findUnique({
    where: { id: session.userId },
  });

  return <ProfileClient user={user} />;
}
