document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!window.confirm(form.dataset.confirm)) event.preventDefault();
    });
  });

  const rateButton = document.getElementById("rate-demo-button");
  const rateResult = document.getElementById("rate-demo-result");
  if (rateButton && rateResult) {
    rateButton.addEventListener("click", async () => {
      rateButton.disabled = true;
      try {
        const token = document.querySelector('meta[name="csrf-token"]').content;
        const response = await fetch("/demo/rate-limit", {
          method: "POST",
          headers: { "X-CSRF-Token": token }
        });
        const result = await response.json();
        rateResult.textContent = result.message;
      } catch (_error) {
        rateResult.textContent = "The local demo request could not be completed.";
      } finally {
        rateButton.disabled = false;
      }
    });
  }
});
