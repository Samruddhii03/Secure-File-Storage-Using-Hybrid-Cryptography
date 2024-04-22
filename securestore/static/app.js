// The pages work without this script. It adds file names, a show button and progress texts.

for (const drop of document.querySelectorAll(".drop")) {
  const input = drop.querySelector("input");
  const text = drop.querySelector(".drop-text");
  const update = () => {
    const file = input.files[0];
    text.textContent = file ? file.name : text.dataset.empty;
    drop.classList.toggle("filled", Boolean(file));
    drop.classList.remove("over");
  };
  input.addEventListener("change", update);
  input.addEventListener("dragenter", () => drop.classList.add("over"));
  input.addEventListener("dragleave", () => drop.classList.remove("over"));
  input.addEventListener("drop", () => drop.classList.remove("over"));
  update(); // The browser may have kept the file after "back".
}

for (const button of document.querySelectorAll(".show")) {
  const input = document.getElementById(button.dataset.shows);
  button.hidden = false;
  button.setAttribute("aria-label", "Show the passphrase");
  button.addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    button.textContent = show ? "Hide" : "Show";
    button.setAttribute("aria-label", show ? "Hide the passphrase" : "Show the passphrase");
  });
}

const repeat = document.getElementById("repeat");
if (repeat) {
  const first = document.getElementById("passphrase");
  const compare = () =>
    repeat.setCustomValidity(repeat.value === first.value ? "" : "The two passphrases are different.");
  first.addEventListener("input", compare);
  repeat.addEventListener("input", compare);
}

for (const form of document.querySelectorAll("form[data-busy]")) {
  const button = form.querySelector(".primary");
  const label = button.textContent;
  const reset = () => {
    button.disabled = false;
    button.textContent = label;
  };
  form.addEventListener("submit", async (event) => {
    const status = form.querySelector("[role=status]");
    button.textContent = form.dataset.busy;
    if (!status) {
      button.disabled = true;
      return;
    }
    // A download does not load a new page, so fetch it to know when it is finished.
    event.preventDefault();
    const body = new FormData(form);
    button.disabled = true;
    status.hidden = true;
    try {
      const response = await fetch(form.action, { method: "POST", body: form.enctype.startsWith("multipart") ? body : new URLSearchParams(body) });
      if (!response.ok) {
        const page = new DOMParser().parseFromString(await response.text(), "text/html");
        const message = page.querySelector("[role=alert]") ?? page.querySelector(".lead");
        showError(form, message.textContent);
        return;
      }
      const link = document.createElement("a");
      link.href = URL.createObjectURL(await response.blob());
      link.download = nameFrom(response.headers.get("Content-Disposition"));
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 10000);
      document.querySelector("[role=alert]")?.remove();
      status.textContent = form.dataset.done;
      status.hidden = false;
    } catch {
      showError(form, "The server did not answer. Check that the app is still running.");
    } finally {
      reset();
    }
  });
  window.addEventListener("pageshow", reset);
}

function showError(form, text) {
  document.querySelector("[role=alert]")?.remove();
  const box = document.createElement("p");
  box.className = "notice error";
  box.setAttribute("role", "alert");
  box.textContent = text;
  form.append(box);
}

function nameFrom(header) {
  const encoded = /filename\*=UTF-8''([^;]+)/.exec(header);
  if (encoded) return decodeURIComponent(encoded[1]);
  return /filename="?([^";]+)"?/.exec(header)?.[1] ?? "download";
}
