import { useEffect, useState } from "react";
import { api } from "../api/client";

/** Live OpenRouter model picker: search the full catalog, or type any id manually. */
export function OpenRouterModelPicker({
  value,
  onChange,
}: {
  value: string;
  onChange: (id: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [models, setModels] = useState<string[]>([]);
  const [count, setCount] = useState(0);
  const [source, setSource] = useState("");
  const [loading, setLoading] = useState(false);

  const fetchModels = async (q: string, refresh = false) => {
    try {
      setLoading(true);
      const res = await api.openRouterModels(q, refresh);
      setModels(res.models || []);
      setCount(res.count ?? 0);
      setSource(res.source || "");
    } catch {
      setModels([]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchModels("");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const t = setTimeout(() => fetchModels(query), 350);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query]);

  const popular = [
    "openrouter/free",
    "nvidia/nemotron-3-ultra-550b-a55b:free",
    "google/gemma-4-31b-it:free",
    "deepseek/deepseek-v4.1-flash",
    "deepseek/deepseek-v4-pro",
    "openai/gpt-4o-mini",
  ];

  return (
    <div>
      <label className="muted small" style={{ fontWeight: 600 }}>
        2. OpenRouter Model — any id from the live catalog ({count || "…"} models{source ? `, ${source}` : ""}):
      </label>
      <input
        className="mono"
        style={{ width: "100%", marginTop: 4 }}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder="e.g. openrouter/free or nvidia/nemotron-3-ultra-550b-a55b:free"
        list="openrouter-model-catalog"
      />
      <datalist id="openrouter-model-catalog">
        {models.slice(0, 200).map((m) => (
          <option key={m} value={m} />
        ))}
      </datalist>

      <div className="row" style={{ gap: 8, marginTop: 8, marginBottom: 8 }}>
        <input
          className="mono small"
          style={{ flex: 1 }}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="🔍 Search all OpenRouter models (e.g. llama, claude, free)…"
        />
        <button
          type="button"
          className="small ghost"
          onClick={() => fetchModels(query, true)}
          disabled={loading}
        >
          {loading ? "Loading…" : "↻ Refresh catalog"}
        </button>
      </div>

      {query.trim() || models.length > 0 ? (
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            gap: 6,
            maxHeight: 132,
            overflowY: "auto",
            marginBottom: 8,
          }}
        >
          {(query.trim() ? models.slice(0, 30) : popular).map((m) => (
            <button
              key={m}
              type="button"
              className={`chip small${value === m ? " active" : ""}`}
              onClick={() => onChange(m)}
              title={m}
            >
              {m}
            </button>
          ))}
        </div>
      ) : null}
      <p className="muted small" style={{ margin: "0 0 14px" }}>
        Any model id works — including <code>:free</code> variants. Full list at openrouter.ai/models.
      </p>
    </div>
  );
}
