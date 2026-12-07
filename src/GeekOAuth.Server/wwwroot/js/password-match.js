// "Passwords don't match." under a confirm field as soon as it differs from the field it names (data-must-match), and a
// submit that is held until they match. The server checks the same thing with the same words, so this only says it sooner.
(() => {
  const message = "Passwords don't match.";

  const check = (confirm) => {
    const original = document.getElementById(confirm.dataset.mustMatch);
    const note = document.getElementById(confirm.getAttribute("aria-describedby")?.split(" ").pop() ?? "");
    if (!original || !note) return true;

    const mismatch = confirm.value !== "" && confirm.value !== original.value;
    if (mismatch) {
      note.textContent = message;
      confirm.setAttribute("aria-invalid", "true");
    } else if (note.textContent === message) {
      note.textContent = "";
      confirm.removeAttribute("aria-invalid");
    }
    return !mismatch;
  };

  document.addEventListener("input", (event) => {
    for (const confirm of document.querySelectorAll("[data-must-match]")) {
      if (event.target === confirm || event.target.id === confirm.dataset.mustMatch) check(confirm);
    }
  });

  document.addEventListener("submit", (event) => {
    for (const confirm of event.target.querySelectorAll("[data-must-match]")) {
      if (!check(confirm)) {
        event.preventDefault();
        confirm.focus();
        return;
      }
    }
  });
})();
