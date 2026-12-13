import { useEffect, useState } from "react";
import { Plus, ShieldCheck } from "lucide-react";
import { api } from "../api/client";
import { PageHeader } from "../components/PageHeader";

export function ScopePage({ pid }: { pid: number }) {
  const [rules, setRules] = useState<any[]>([]);
  const [pattern, setPattern] = useState("");
  const [ruleType, setRuleType] = useState<"allow" | "deny">("allow");
  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(false);

  const loadScope = async () => {
    try {
      setLoading(true);
      setRules(await api.scopeRules(pid));
    } catch (e: any) {
      setMessage(String(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadScope();
  }, [pid]);

  const addRule = async () => {
    if (!pattern.trim()) return;
    try {
      setMessage("");
      await api.addScopeRule(pid, pattern.trim(), ruleType === "deny" ? "exclude" : "allow");
      setPattern("");
      setMessage("Rule added.");
      loadScope();
    } catch (e: any) {
      setMessage(`Error: ${e.message || e}`);
    }
  };

  return (
    <div className="page">
      <PageHeader
        eyebrow="Setup"
        title="Scope"
        subtitle="Allow and deny patterns are enforced by the backend before any request is sent."
        actions={
          <span className="badge allowed">
            <ShieldCheck size={12} /> Default deny
          </span>
        }
      />

      <div className="tac-panel stack">
        <div>
          <h2 className="section-title">Add a rule</h2>
          <p className="section-subtitle">
            Use <code>*</code> for wildcards. Requests matching a deny rule are always blocked.
          </p>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            addRule();
          }}
          className="toolbar"
          style={{ margin: 0 }}
        >
          <select
            value={ruleType}
            onChange={(e) => setRuleType(e.target.value as "allow" | "deny")}
            style={{ width: 120 }}
          >
            <option value="allow">Allow</option>
            <option value="deny">Deny</option>
          </select>
          <input
            className="mono"
            value={pattern}
            onChange={(e) => setPattern(e.target.value)}
            placeholder="https://target.com/api/* or *.target.com"
            style={{ flex: 1, minWidth: 240 }}
          />
          <button type="submit" className="primary" disabled={!pattern.trim()}>
            <Plus size={13} /> Add rule
          </button>
        </form>

        {message && <div className="mono xs muted">{message}</div>}
      </div>

      <div className="tac-panel" style={{ padding: 0, overflow: "hidden" }}>
        <div className="section-head" style={{ padding: "14px 16px 10px" }}>
          <h2 className="section-title">Rules ({rules.length})</h2>
        </div>

        {loading ? (
          <div style={{ padding: 16 }}>
            <div className="skeleton" />
            <div className="skeleton" />
          </div>
        ) : rules.length === 0 ? (
          <div className="empty-state" style={{ border: "none" }}>
            No rules yet. Add at least one allow rule before running recon or the agent.
          </div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Type</th>
                <th>Pattern</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((r, i) => (
                <tr key={r.id || i}>
                  <td>
                    <span className={`badge ${r.rule_type === "allow" ? "allowed" : "denied"}`}>
                      {r.rule_type === "allow" ? "ALLOW" : "DENY"}
                    </span>
                  </td>
                  <td className="mono small" style={{ fontWeight: 600 }}>{r.pattern}</td>
                  <td className="mono xs muted">{r.created_at ? r.created_at.split("T")[0] : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
