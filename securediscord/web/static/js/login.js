const form = document.getElementById("login-form");
const error = document.getElementById("login-error");

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  error.hidden = true;
  const button = form.querySelector("button");
  button.disabled = true;
  try {
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-SecureDiscord": "1" },
      body: JSON.stringify({ username: form.username.value.trim().toLowerCase(), password: form.password.value }),
    });
    if (res.ok) {
      location.href = "/";
      return;
    }
    const body = await res.json().catch(() => ({}));
    error.textContent = body.error || `Sign in failed (${res.status})`;
    error.hidden = false;
  } catch {
    error.textContent = "Can't reach the server.";
    error.hidden = false;
  } finally {
    button.disabled = false;
  }
});
