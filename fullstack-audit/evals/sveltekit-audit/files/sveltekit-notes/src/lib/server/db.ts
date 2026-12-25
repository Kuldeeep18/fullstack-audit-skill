export interface UserRecord {
  id: string;
  email: string;
  role: "member" | "admin";
  passwordHash: string;
  secretResetToken: string;
}

export interface NoteRecord {
  id: string;
  ownerId: string;
  title: string;
  bodyHtml: string;
  author: UserRecord;
}

const USERS: UserRecord[] = [
  {
    id: "u1",
    email: "alice@example.edu",
    role: "member",
    passwordHash: "scrypt$placeholder_hash_alice",
    secretResetToken: "reset-placeholder-token-alice",
  },
  {
    id: "u2",
    email: "bob@example.edu",
    role: "admin",
    passwordHash: "scrypt$placeholder_hash_bob",
    secretResetToken: "reset-placeholder-token-bob",
  },
];

let NOTES: NoteRecord[] = [
  {
    id: "n1",
    ownerId: "u1",
    title: "Lab schedule",
    bodyHtml: "<p>Room 204 at 10:00 AM</p>",
    author: USERS[0],
  },
  {
    id: "n2",
    ownerId: "u2",
    title: "Private admin note",
    bodyHtml: "<p>Rotation checklist</p>",
    author: USERS[1],
  },
];

export function findUserByEmail(email: string): UserRecord | undefined {
  return USERS.find((u) => u.email === email);
}

export function listUserNotes(userId: string): NoteRecord[] {
  return NOTES.filter((n) => n.ownerId === userId);
}

export function createNote(ownerId: string, title: string, bodyHtml: string): NoteRecord {
  const author = USERS.find((u) => u.id === ownerId) ?? USERS[0];
  const note: NoteRecord = {
    id: `n${NOTES.length + 1}`,
    ownerId,
    title,
    bodyHtml,
    author,
  };
  NOTES.push(note);
  return note;
}

export function deleteNoteById(id: string): boolean {
  const before = NOTES.length;
  NOTES = NOTES.filter((n) => n.id !== id);
  return NOTES.length < before;
}
