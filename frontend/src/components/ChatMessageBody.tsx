import { useState, type ReactNode } from "react";
import { ChevronDown, ChevronRight, Copy, Check, Brain } from "lucide-react";

function renderInline(text: string): ReactNode[] {
  // Parse inline `code`, **bold**, *italic*, and [label](url) safely into React nodes
  const tokenRe = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*|\[[^\]]+\]\(https?:\/\/[^)]+\))/g;
  const out: ReactNode[] = [];
  let last = 0;
  let m: RegExpExecArray | null;
  let k = 0;

  while ((m = tokenRe.exec(text)) !== null) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const tok = m[0];
    if (tok.startsWith("`") && tok.endsWith("`")) {
      out.push(
        <code key={k++} className="md-inline-code">
          {tok.slice(1, -1)}
        </code>
      );
    } else if (tok.startsWith("**") && tok.endsWith("**")) {
      out.push(<strong key={k++}>{tok.slice(2, -2)}</strong>);
    } else if (tok.startsWith("*") && tok.endsWith("*")) {
      out.push(<em key={k++}>{tok.slice(1, -1)}</em>);
    } else if (tok.startsWith("[")) {
      const lm = tok.match(/^\[([^\]]+)\]\((https?:\/\/[^)]+)\)$/);
      if (lm) {
        out.push(
          <a key={k++} href={lm[2]} target="_blank" rel="noreferrer" className="md-link">
            {lm[1]}
          </a>
        );
      } else {
        out.push(tok);
      }
    }
    last = m.index + tok.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function CodeBlock({ lang, code }: { lang: string; code: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="md-code-wrap">
      <div className="md-code-head">
        <span className="mono xs muted">{lang || "text"}</span>
        <button
          type="button"
          className="ghost small"
          style={{ padding: "2px 6px", minHeight: 20, fontSize: 10 }}
          onClick={() => {
            navigator.clipboard.writeText(code);
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          }}
        >
          {copied ? <Check size={11} /> : <Copy size={11} />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre className="md-code-pre">{code}</pre>
    </div>
  );
}

function renderMarkdown(md: string): ReactNode[] {
  const segments = (md || "").split(/(```[\s\S]*?```)/g);
  const blocks: ReactNode[] = [];
  let key = 0;

  for (const seg of segments) {
    if (!seg) continue;
    if (seg.startsWith("```") && seg.endsWith("```")) {
      const firstNl = seg.indexOf("\n");
      const lang = firstNl > 3 ? seg.slice(3, firstNl).trim() : "";
      const code = firstNl > -1 ? seg.slice(firstNl + 1, -3).replace(/\n$/, "") : seg.slice(3, -3);
      blocks.push(<CodeBlock key={key++} lang={lang} code={code} />);
      continue;
    }

    const lines = seg.split("\n");
    let i = 0;
    while (i < lines.length) {
      const line = lines[i];
      const trimmed = line.trim();
      if (!trimmed) {
        i++;
        continue;
      }

      // Headings
      const hm = trimmed.match(/^(#{1,4})\s+(.+)$/);
      if (hm) {
        const level = hm[1].length;
        blocks.push(
          <div key={key++} className={`md-h md-h${level}`}>
            {renderInline(hm[2])}
          </div>
        );
        i++;
        continue;
      }

      // Blockquote
      if (trimmed.startsWith("> ")) {
        const quoteLines: string[] = [];
        while (i < lines.length && lines[i].trim().startsWith("> ")) {
          quoteLines.push(lines[i].trim().slice(2));
          i++;
        }
        blocks.push(
          <blockquote key={key++} className="md-quote">
            {renderInline(quoteLines.join(" "))}
          </blockquote>
        );
        continue;
      }

      // Unordered list
      if (/^[-*]\s+/.test(trimmed)) {
        const items: string[] = [];
        while (i < lines.length && /^[-*]\s+/.test(lines[i].trim())) {
          items.push(lines[i].trim().replace(/^[-*]\s+/, ""));
          i++;
        }
        blocks.push(
          <ul key={key++} className="md-list">
            {items.map((it, idx) => (
              <li key={idx}>{renderInline(it)}</li>
            ))}
          </ul>
        );
        continue;
      }

      // Ordered list
      if (/^\d+\.\s+/.test(trimmed)) {
        const items: string[] = [];
        while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
          items.push(lines[i].trim().replace(/^\d+\.\s+/, ""));
          i++;
        }
        blocks.push(
          <ol key={key++} className="md-list">
            {items.map((it, idx) => (
              <li key={idx}>{renderInline(it)}</li>
            ))}
          </ol>
        );
        continue;
      }

      // Paragraph
      const para: string[] = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        !/^(#{1,4}\s+|>\s+|[-*]\s+|\d+\.\s+)/.test(lines[i].trim())
      ) {
        para.push(lines[i].trim());
        i++;
      }
      blocks.push(
        <p key={key++} className="md-p">
          {renderInline(para.join(" "))}
        </p>
      );
    }
  }
  return blocks;
}

export function ThinkingToggle({
  thinking,
  isThinking,
  latencyMs,
}: {
  thinking: string;
  isThinking?: boolean;
  latencyMs?: number;
}) {
  const [open, setOpen] = useState(false);
  if (!thinking && !isThinking) return null;

  const label = isThinking
    ? "Thinking…"
    : latencyMs
    ? `Thought for ${(latencyMs / 1000).toFixed(1)}s`
    : "Thought process";

  return (
    <div className="think-wrap">
      <button
        type="button"
        className="think-toggle"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
      >
        {isThinking ? (
          <span className="pulse-dot" style={{ background: "var(--crimson)" }} />
        ) : (
          <Brain size={12} style={{ color: "var(--muted)" }} />
        )}
        <span>{label}</span>
        {open ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
      </button>
      {open && (
        <div className="think-body">
          {thinking || "Analyzing context…"}
        </div>
      )}
    </div>
  );
}

export function ChatMessageBody({
  content,
  thinking,
  isThinking,
  streaming,
  meta,
}: {
  content: string;
  thinking?: string;
  isThinking?: boolean;
  streaming?: boolean;
  meta?: { provider?: string; model?: string; latency_ms?: number };
}) {
  const [copiedMsg, setCopiedMsg] = useState(false);

  return (
    <div className="stack" style={{ gap: 8 }}>
      <ThinkingToggle
        thinking={thinking || ""}
        isThinking={isThinking}
        latencyMs={meta?.latency_ms}
      />

      {content && <div className="md-body">{renderMarkdown(content)}</div>}
      {streaming && <span className="cursor-blink" />}

      {!streaming && content && (meta?.model || meta?.provider) && (
        <div className="chat-meta-row">
          <span className="mono xs muted">
            {meta.provider ? `${meta.provider}` : ""}
            {meta.model ? ` · ${meta.model}` : ""}
            {meta.latency_ms ? ` · ${(meta.latency_ms / 1000).toFixed(2)}s` : ""}
          </span>
          <button
            type="button"
            className="ghost small"
            style={{ padding: "1px 6px", minHeight: 20, fontSize: 10 }}
            onClick={() => {
              navigator.clipboard.writeText(content);
              setCopiedMsg(true);
              setTimeout(() => setCopiedMsg(false), 1500);
            }}
          >
            {copiedMsg ? <Check size={10} /> : <Copy size={10} />}
            {copiedMsg ? "Copied" : "Copy"}
          </button>
        </div>
      )}
    </div>
  );
}
