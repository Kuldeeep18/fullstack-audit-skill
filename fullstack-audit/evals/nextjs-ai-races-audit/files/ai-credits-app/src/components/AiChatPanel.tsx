"use client";

import type OpenAI from "openai";

export function AiChatPanel({
  completion,
}: {
  completion: OpenAI.Chat.Completions.ChatCompletion;
}) {
  const model_output = completion.choices[0]?.message?.content ?? "";
  return <div dangerouslySetInnerHTML={{ __html: model_output }} />;
}
