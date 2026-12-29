"use client";

import DOMPurify from "isomorphic-dompurify";

export function SafeAiPreview({ replyHtml }: { replyHtml: string }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(replyHtml) }} />;
}
