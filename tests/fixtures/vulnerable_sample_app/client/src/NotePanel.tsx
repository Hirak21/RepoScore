import * as React from "react";

interface NotePanelProps {
  html: string;
}

// Renders server-provided HTML directly into the DOM.
export default function NotePanel({ html }: NotePanelProps) {
  // eslint-disable-next-line react/no-danger
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
