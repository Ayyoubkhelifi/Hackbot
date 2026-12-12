const BATCH_LIMIT = 50;
let queue = [];

function flush() {
  if (queue.length === 0) return;
  const batch = queue.splice(0, BATCH_LIMIT);
  chrome.storage.local.get(["apiUrl", "projectId", "apiKey"], ({ apiUrl, projectId, apiKey }) => {
    const base = (apiUrl || "http://127.0.0.1:8000").replace(/\/$/, "");
    const pid = Number(projectId || 1);
    const headers = { "Content-Type": "application/json" };
    if (apiKey) headers["X-API-Key"] = apiKey;
    fetch(`${base}/projects/${pid}/traffic/ingest`, {
      method: "POST",
      headers,
      body: JSON.stringify({ entries: batch, source: "extension" }),
    }).catch(() => {});
  });
}

setInterval(flush, 3000);

chrome.webRequest.onCompleted.addListener(
  (details) => {
    chrome.storage.local.get(["capturing", "apiUrl"], ({ capturing, apiUrl }) => {
      if (!capturing) return;
      const base = apiUrl || "http://127.0.0.1:8000";
      if (details.url.startsWith(base)) return;
      if (["image", "font", "stylesheet", "media"].includes(details.type)) return;
      queue.push({
        method: details.method,
        url: details.url,
        status_code: details.statusCode,
        source: "extension",
      });
      if (queue.length >= BATCH_LIMIT) flush();
    });
  },
  { urls: ["<all_urls>"] }
);
