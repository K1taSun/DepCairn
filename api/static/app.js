document.addEventListener("DOMContentLoaded", () => {
  const sourceSelect = document.getElementById("sourceType");
  const githubWrap = document.getElementById("githubUrlWrap");
  const manifestWrap = document.getElementById("manifestWrap");
  const fileInput = document.getElementById("manifestFile");
  const apiKeyInput = document.getElementById("apiKeyInput");
  const statusEl = document.getElementById("formStatus");
  const projectForm = document.getElementById("projectForm");
  const demoSeedBtn = document.getElementById("demoSeedBtn");
  const refreshBtn = document.getElementById("refreshBtn");

  if (apiKeyInput) {
    apiKeyInput.value = sessionStorage.getItem("depcairn_api_key") || "";
    apiKeyInput.addEventListener("input", () => {
      sessionStorage.setItem("depcairn_api_key", apiKeyInput.value.trim());
    });
  }

  function authHeaders(extra = {}) {
    const headers = { ...extra };
    const key = apiKeyInput ? apiKeyInput.value.trim() : (sessionStorage.getItem("depcairn_api_key") || "");
    if (key) {
      headers["X-API-Key"] = key;
    }
    return headers;
  }

  if (sourceSelect && githubWrap && manifestWrap) {
    sourceSelect.addEventListener("change", () => {
      const isGh = sourceSelect.value === "github";
      githubWrap.classList.toggle("hidden", !isGh);
      manifestWrap.classList.toggle("hidden", isGh);
    });
  }

  if (projectForm) {
    projectForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (statusEl) statusEl.textContent = "Submitting...";
      const projName = document.getElementById("projName").value;
      const srcType = sourceSelect.value;
      const selectedFile = fileInput && fileInput.files && fileInput.files[0];

      let res;
      if (selectedFile && srcType !== "github") {
        const fd = new FormData();
        fd.append("name", projName);
        fd.append("source_type", srcType);
        fd.append("file", selectedFile);
        res = await fetch("/api/projects/upload", {
          method: "POST",
          headers: authHeaders(),
          body: fd,
        });
      } else {
        const payload = {
          name: projName,
          source_type: srcType,
          manifest: document.getElementById("manifestText").value,
          github_url: document.getElementById("githubUrl").value,
        };
        res = await fetch("/api/projects", {
          method: "POST",
          headers: authHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify(payload),
        });
      }

      if (res.ok) {
        if (statusEl) statusEl.textContent = "Queued! Reloading...";
        setTimeout(() => location.reload(), 900);
      } else {
        const err = await res.json().catch(() => ({ detail: "Request failed" }));
        if (statusEl) statusEl.textContent = "Error: " + (err.detail || res.status);
      }
    });
  }

  if (demoSeedBtn) {
    demoSeedBtn.addEventListener("click", async () => {
      if (statusEl) statusEl.textContent = "Seeding 3 demo projects...";
      const res = await fetch("/api/demo/seed", { method: "POST", headers: authHeaders() });
      if (res.ok) {
        setTimeout(() => location.reload(), 1200);
      } else if (statusEl) {
        statusEl.textContent = "Error: HTTP " + res.status;
      }
    });
  }

  if (refreshBtn) {
    refreshBtn.addEventListener("click", () => location.reload());
  }

  document.querySelectorAll("[data-rescan-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-rescan-id");
      await fetch(`/api/projects/${id}/scan`, { method: "POST", headers: authHeaders() });
      setTimeout(() => location.reload(), 900);
    });
  });

  document.querySelectorAll("[data-delete-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-delete-id");
      await fetch(`/api/projects/${id}`, { method: "DELETE", headers: authHeaders() });
      location.reload();
    });
  });

  const dashboardRoot = document.getElementById("dashboardRoot");
  if (dashboardRoot && dashboardRoot.getAttribute("data-has-pending") === "true") {
    setTimeout(() => location.reload(), 2500);
  }
});
