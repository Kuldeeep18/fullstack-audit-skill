"use client";

type ProfileProps = {
  user: {
    id: string;
    name: string;
    email: string;
    passwordHash?: string;
    apiToken?: string;
  } | null;
};

export function ProfileClient({ user }: ProfileProps) {
  if (!user) return <p>Not signed in</p>;
  return (
    <section>
      <h1>{user.name}</h1>
      <p>{user.email}</p>
    </section>
  );
}
