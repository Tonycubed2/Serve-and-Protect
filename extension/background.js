importScripts("phishing.js");

const endpoint = "http://127.0.0.1:47831";
let rulesPromise;

function loadRules() {
  if (!rulesPromise) {
    rulesPromise = fetch(chrome.runtime.getURL("rules.json")).then((response) => response.json());
  }
  return rulesPromise;
}

async function checkUrl(url) {
  try {
    const response = await fetch(endpoint + "/v1/credential-check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    });
    if (response.ok) return await response.json();
  } catch (error) {
    /* The desktop app is not running. Use the packaged rules. */
  }
  const rules = await loadRules();
  return evaluateCredentialUrl(url, rules);
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || (message.type !== "check" && message.type !== "override")) return;
  if (message.type === "override") {
    fetch(endpoint + "/v1/credential-override", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: message.url || "" })
    }).catch(() => {});
    sendResponse({ ok: true });
    return;
  }
  checkUrl(message.url || "").then(sendResponse);
  return true;
});
