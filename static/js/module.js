(function () {
  const page = document.querySelector(".module-page");
  if (!page) return;
  const algo = page.dataset.algo;

  const form = document.getElementById("cryptoForm");
  const inputText = document.getElementById("inputText");
  const inputKey = document.getElementById("inputKey");
  const resetBtn = document.getElementById("resetBtn");
  const submitBtn = document.getElementById("submitBtn");
  const formError = document.getElementById("formError");

  const resultBox = document.getElementById("resultBox");
  const resultModeBadge = document.getElementById("resultModeBadge");
  const solutionToggle = document.getElementById("solutionToggle");
  const solutionPanel = document.getElementById("solutionPanel");
  const keySteps = document.getElementById("keySteps");
  const mainSteps = document.getElementById("mainSteps");
  const keySection = document.getElementById("keySection");

  function clearError() {
    formError.hidden = true;
    formError.textContent = "";
  }

  function showError(msg) {
    formError.hidden = false;
    formError.textContent = msg;
  }

  function renderResultChips(resultStr) {
    resultBox.innerHTML = "";
    const isBinary = /^[01]+$/.test(resultStr);
    const group = isBinary ? 4 : 2; // group bits by nibble, hex chars by byte-pair
    for (let i = 0; i < resultStr.length; i++) {
      const chip = document.createElement("span");
      chip.className = "result-chip";
      chip.textContent = resultStr[i];
      resultBox.appendChild(chip);
      if ((i + 1) % group === 0 && i !== resultStr.length - 1) {
        const gap = document.createElement("span");
        gap.style.width = "8px";
        resultBox.appendChild(gap);
      }
    }
    const final = document.createElement("div");
    final.className = "result-final";
    final.textContent = resultStr;
    resultBox.appendChild(final);
  }

  function renderStepCard(step) {
    const card = document.createElement("div");
    card.className = "step-card";

    const title = document.createElement("div");
    title.className = "step-title";
    title.textContent = step.title || "";
    card.appendChild(title);

    if (step.detail) {
      const detail = document.createElement("div");
      detail.className = "step-detail";
      detail.textContent = step.detail;
      card.appendChild(detail);
    }

    if (step.bits) {
      const bits = document.createElement("div");
      bits.className = "step-bits";
      bits.textContent = step.bits;
      card.appendChild(bits);
    }

    if (step.matrix) {
      const size = step.matrix.length; // 2 or 4
      const grid = document.createElement("div");
      grid.className = "step-matrix" + (size === 2 ? " small" : "");
      for (let r = 0; r < size; r++) {
        for (let c = 0; c < step.matrix[r].length; c++) {
          const cell = document.createElement("div");
          cell.className = "matrix-cell";
          cell.textContent = step.matrix[r][c];
          grid.appendChild(cell);
        }
      }
      card.appendChild(grid);
    }

    return card;
  }

  function renderSteps(container, steps) {
    container.innerHTML = "";
    (steps || []).forEach((s) => container.appendChild(renderStepCard(s)));
  }

  function reset() {
    form.reset();
    clearError();
    resultBox.innerHTML = '<span class="result-placeholder">Hasil akan tampil di sini setelah Submit.</span>';
    resultModeBadge.textContent = "";
    solutionToggle.hidden = true;
    solutionPanel.hidden = true;
    solutionToggle.classList.remove("open");
    keySteps.innerHTML = "";
    mainSteps.innerHTML = "";
  }

  resetBtn.addEventListener("click", reset);

  solutionToggle.addEventListener("click", () => {
    const isOpen = !solutionPanel.hidden;
    solutionPanel.hidden = isOpen;
    solutionToggle.classList.toggle("open", !isOpen);
    solutionToggle.querySelector("span").textContent = isOpen
      ? "Tampilkan Solusi Penyelesaian"
      : "Sembunyikan Solusi Penyelesaian";
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    clearError();
    const mode = form.querySelector('input[name="mode"]:checked').value;
    submitBtn.disabled = true;
    submitBtn.textContent = "Memproses...";

    try {
      const res = await fetch(`/api/${algo}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: inputText.value,
          key: inputKey.value,
          mode: mode,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        showError(data.error || "Terjadi kesalahan pada input.");
        return;
      }

      resultModeBadge.textContent = mode === "encrypt" ? "ENKRIPSI" : "DEKRIPSI";
      renderResultChips(data.result);

      if (data.key_steps && data.key_steps.length) {
        renderSteps(keySteps, data.key_steps);
        keySection.hidden = false;
      } else {
        keySection.hidden = true;
      }
      renderSteps(mainSteps, data.main_steps);

      solutionToggle.hidden = false;
      solutionPanel.hidden = true;
      solutionToggle.classList.remove("open");
      solutionToggle.querySelector("span").textContent = "Tampilkan Solusi Penyelesaian";
    } catch (err) {
      showError("Gagal terhubung ke server: " + err.message);
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Submit";
    }
  });
})();
