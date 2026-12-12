const btn = document.getElementById("toggle");
const statusEl = document.getElementById("status");
const apiUrlEl = document.getElementById("apiUrl");
const projectIdEl = document.getElementById("projectId");
const apiKeyEl = document.getElementById("apiKey");

chrome.storage.local.get(["capturing", "apiUrl", "projectId", "apiKey"], (res) => {
  if (res.apiUrl) apiUrlEl.value = res.apiUrl;
  if (res.projectId) projectIdEl.value = res.projectId;
  if (res.apiKey) apiKeyEl.value = res.apiKey;
  render(Boolean(res.capturing));
});

function render(capturing) {
  btn.textContent = capturing ? "Stop Capture" : "Start Capture";
  btn.className = capturing ? "stop" : "";
  statusEl.textContent = capturing ? "Capturing in-scope requests…" : "Idle";
}

btn.addEventListener("click", () => {
  chrome.storage.local.get(["capturing"], (res) => {
    const next = !res.capturing;
    chrome.storage.local.set({
      capturing: next,
      apiUrl: apiUrlEl.value.trim(),
      projectId: Number(projectIdEl.value || 1),
      apiKey: apiKeyEl.value.trim(),
    }, () => render(next));
  });
});
