/* The browser supplies a single-use install prompt when this page is eligible. */
(() => {
  const button = document.getElementById("installApp");
  if (!button || !window.isSecureContext || matchMedia("(display-mode: standalone)").matches) return;

  let pending = null;
  function clearPrompt() {
    pending = null;
    button.hidden = true;
  }

  window.addEventListener("beforeinstallprompt", event => {
    event.preventDefault();
    pending = event;
    button.hidden = false;
  });
  window.addEventListener("appinstalled", clearPrompt);
  button.addEventListener("click", async () => {
    if (!pending) return;
    const installEvent = pending;
    clearPrompt();
    const menu = button.closest("details");
    if (menu) menu.open = false;
    try {
      await installEvent.prompt();
    } catch {
      // A browser can revoke an outstanding prompt, for example after installation in another tab.
      const message = "Install VAULT from the browser menu if available.";
      if (typeof toast === "function") toast(message, {type: "info"});
      else document.getElementById("status").textContent = message;
    }
  });
})();
