import React from "react";
import CodeMirror from "@uiw/react-codemirror";
import { json } from "@codemirror/lang-json";
const extensions = [json()];
export default function Editor({
  value,
  dark,
  onChange,
}: {
  value: string;
  dark: boolean;
  onChange: (text: string) => void;
}) {
  return (
    <CodeMirror
      value={value}
      theme={dark ? "dark" : "light"}
      maxHeight="32vh"
      extensions={extensions}
      onChange={onChange}
    />
  );
}
