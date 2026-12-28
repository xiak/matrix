import { memo, type ReactNode } from "react";
import { Lexer, type MarkedToken, type Token } from "marked";
import styles from "./MarkdownSummary.module.css";

// Only evidence supplied as Markdown may use this component. Neither log output
// nor any token property is interpreted as HTML, a URL, or an executable action.
function summary(markdown: string): ReactNode {
  if (markdown.length > 8192 || new TextEncoder().encode(markdown).length > 8192) return null;
  let remaining = 384;
  function nodes(tokens: Token[], depth = 0): ReactNode {
    if (depth > 10 || tokens.length > remaining) throw new RangeError();
    remaining -= tokens.length;
    return tokens.map((item, key): ReactNode => {
      // The lexer is local, with no extensions or custom renderers.
      const token = item as MarkedToken;
      const children = (items: Token[]) => nodes(items, depth + 1);
      switch (token.type) {
        case "heading": return <h4 key={key}>{children(token.tokens)}</h4>;
        case "paragraph": return <p key={key}>{children(token.tokens)}</p>;
        case "text": return token.tokens ? children(token.tokens) : token.text;
        case "escape": return token.text;
        case "strong": return <strong key={key}>{children(token.tokens)}</strong>;
        case "em": return <em key={key}>{children(token.tokens)}</em>;
        case "code": return <pre key={key}><code>{token.text}</code></pre>;
        case "codespan": return <code key={key}>{token.text}</code>;
        case "list": return token.ordered ? <ol key={key}>{children(token.items)}</ol> :
          <ul key={key}>{children(token.items)}</ul>;
        case "list_item": return <li key={key}>{children(token.tokens)}</li>;
        case "br": return <br key={key} />;
        case "link": return token.text;
        default: return null;
      }
    });
  }
  try {
    return nodes(Lexer.lex(markdown, { gfm: false }));
  } catch {
    return <pre>{markdown}</pre>;
  }
}

export const MarkdownSummary = memo(function MarkdownSummary({ markdown }: { markdown: string }) {
  return <div className={styles.summary}>{summary(markdown)}</div>;
});
