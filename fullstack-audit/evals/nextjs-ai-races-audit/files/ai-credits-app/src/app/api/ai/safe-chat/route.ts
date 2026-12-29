import OpenAI from "openai";
import { NextResponse } from "next/server";
import DOMPurify from "isomorphic-dompurify";
import { getServerSession } from "@/lib/auth";
import { ratelimit } from "@/lib/ratelimit";

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

export async function POST(req: Request) {
  const session = await getServerSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const { success } = await ratelimit.limit(session.user.id);
  if (!success) {
    return NextResponse.json({ error: "Too many requests" }, { status: 429 });
  }

  const { question } = await req.json();
  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [
      { role: "system", content: "Answer concisely using only verified account FAQ." },
      { role: "user", content: String(question ?? "").slice(0, 500) },
    ],
  });

  const safeHtml = DOMPurify.sanitize(completion.choices[0]?.message?.content ?? "");
  return NextResponse.json({ replyHtml: safeHtml });
}
