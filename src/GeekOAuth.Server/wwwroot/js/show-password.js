// The eye in a password field: switches the field it names between hidden and readable. The icon follows aria-pressed
// (auth.css), so the script changes only state. One listener for the page, for every [data-toggle-password] button.
document.addEventListener("click", (event) => {
  const button = event.target.closest("[data-toggle-password]");
  if (!button) return;
  const input = document.getElementById(button.dataset.togglePassword);
  if (!input) return;

  const show = input.type === "password";
  input.type = show ? "text" : "password";
  const label = show ? "Hide password" : "Show password";
  button.setAttribute("aria-pressed", String(show));
  button.setAttribute("aria-label", label);
  button.setAttribute("title", label);

  // Keep the caret where it was, at the end of what was typed.
  input.focus();
  const end = input.value.length;
  input.setSelectionRange(end, end);
});
