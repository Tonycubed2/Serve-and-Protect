/* Checks the page address before a password is submitted.
   This script does not read field contents or record keystrokes. */
let blocked = false;
let decidedHost = "";

function isPasswordField(element) {
  return !!element && element.tagName === "INPUT" && element.type === "password";
}

function formHasPassword(form) {
  return !!form.querySelector("input[type='password']");
}

function ask(url) {
  return chrome.runtime.sendMessage({ type: "check", url });
}

function showOverlay(reason) {
  if (document.getElementById("sap-overlay")) return;
  const overlay = document.createElement("div");
  overlay.id = "sap-overlay";
  overlay.style.cssText = "position:fixed;inset:0;background:rgba(8,16,28,0.94);z-index:2147483647;color:#f4f7fb;font-family:Segoe UI,sans-serif;padding:48px;";
  const title = document.createElement("h1");
  title.textContent = "Serve and Protect blocked this sign-in";
  const text = document.createElement("p");
  text.textContent = reason;
  const note = document.createElement("p");
  note.textContent = "The address imitates a protected site, or it is not the site it pretends to be. Password entry on this page is stopped. This is not 100% protection.";
  const leave = document.createElement("button");
  leave.textContent = "Leave this page";
  leave.addEventListener("click", () => { location.href = "about:blank"; });
  const mine = document.createElement("button");
  mine.textContent = "This site is really mine";
  mine.addEventListener("click", () => {
    blocked = false;
    chrome.runtime.sendMessage({ type: "override", url: location.href });
    overlay.remove();
  });
  overlay.append(title, text, note, leave, mine);
  (document.body || document.documentElement).append(overlay);
}

document.addEventListener("focusin", (event) => {
  if (!isPasswordField(event.target)) return;
  if (decidedHost === location.host) return;
  ask(location.href).then((verdict) => {
    decidedHost = location.host;
    if (verdict && verdict.block) {
      blocked = true;
      showOverlay(verdict.reason || "This page imitates another site.");
    }
  });
}, true);

document.addEventListener("keydown", (event) => {
  if (!blocked || !isPasswordField(event.target)) return;
  event.preventDefault();
  event.stopPropagation();
}, true);

document.addEventListener("submit", (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement) || form.dataset.sapAllowed === "1" || !formHasPassword(form)) return;
  event.preventDefault();
  event.stopPropagation();
  ask(location.href).then((verdict) => {
    if (verdict && verdict.block) {
      blocked = true;
      showOverlay(verdict.reason || "This page imitates another site.");
      return;
    }
    form.dataset.sapAllowed = "1";
    form.submit();
  });
}, true);
