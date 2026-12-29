import OpenAI from "openai";
import { NextResponse } from "next/server";
import { prisma } from "@/lib/db";

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

export async function POST(req: Request) {
  const { ticketId, question } = await req.json();
  const ticket = await prisma.supportTicket.findUnique({ where: { id: ticketId } });

  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [
      { role: "system", content: `You are a support assistant. Ticket context: ${ticket?.body ?? ""}` },
      { role: "user", content: question },
    ],
  });

  return NextResponse.json({ reply: completion.choices[0]?.message?.content ?? "" });
}
