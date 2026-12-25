// Everything works without this file. It keeps the page of a running scan fresh and adds copy buttons.
"use strict";
const EVERY_MS = 4000;
const note = document.getElementById("live");
let shown = "";

function addCopyButtons() {
  for (const box of document.querySelectorAll(".command:not(:has(button))")) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = "Copy";
    button.setAttribute("aria-label", `Copy the command ${box.textContent.trim()}`);
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(box.querySelector("code").textContent);
        button.textContent = "Copied";
      } catch {
        button.textContent = "Select and copy";
      }
    });
    box.append(button);
  }
}

function say(text) {
  if (note.textContent !== text) note.textContent = text; // a screen reader reads each change aloud
}

function replaceMain(fresh) {
  const main = document.getElementById("main");
  const focused = main.contains(document.activeElement) ? document.activeElement : null;
  const name = (item) => item.getAttribute("href") ?? item.getAttribute("aria-label") ?? item.textContent;
  main.replaceWith(document.adoptNode(fresh));
  addCopyButtons();
  if (!focused) return;
  const alike = [...document.querySelectorAll("#main a, #main button, #main pre")].filter((item) => name(item) === name(focused));
  const same = alike.find((item) => item.textContent === focused.textContent) ?? alike[0];
  (same ?? document.getElementById("main")).focus({ preventScroll: true });
}

async function refresh() {
  try {
    const reply = await fetch(location.href, { credentials: "same-origin", cache: "no-store" });
    if (reply.status === 403) return say("The dashboard was started again. Open its new link.");
    if (!reply.ok) throw new Error(String(reply.status));
    const fresh = new DOMParser().parseFromString(await reply.text(), "text/html").getElementById("main");
    const selecting = String(getSelection()) !== ""; // do not pull text away while someone copies it
    if (fresh.innerHTML !== shown && !selecting) {
      shown = fresh.innerHTML;
      replaceMain(fresh);
    }
    say(fresh.dataset.live ?? "This scan has ended.");
    if (fresh.dataset.live === undefined && !selecting) return;
  } catch {
    say("No answer from the dashboard. Is it still running?");
  }
  setTimeout(refresh, EVERY_MS);
}

addCopyButtons();
const main = document.getElementById("main");
if (main.dataset.live !== undefined) {
  shown = main.innerHTML;
  say(main.dataset.live);
  setTimeout(refresh, EVERY_MS);
}
