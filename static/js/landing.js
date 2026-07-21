// Decrypt-reveal animation for hero title: scrambles random hex/binary
// characters that resolve into the real title, echoing the "decryption" theme.
(function () {
  const el = document.getElementById("heroTitle");
  if (!el) return;
  const target = el.dataset.text || el.textContent;
  const glyphs = "01ABCDEF#$%&*!";
  const duration = 900; // ms
  const frameTime = 40;
  let frame = 0;
  const totalFrames = Math.ceil(duration / frameTime);

  function randomGlyph() {
    return glyphs[Math.floor(Math.random() * glyphs.length)];
  }

  const timer = setInterval(() => {
    frame++;
    const revealCount = Math.floor((frame / totalFrames) * target.length);
    let out = "";
    for (let i = 0; i < target.length; i++) {
      if (target[i] === " ") { out += " "; continue; }
      out += i < revealCount ? target[i] : randomGlyph();
    }
    el.textContent = out;
    if (frame >= totalFrames) {
      el.textContent = target;
      clearInterval(timer);
    }
  }, frameTime);

  // Scrolling bit/hex stream in hero background
  const stream = document.getElementById("heroStream");
  if (stream) {
    const chars = "01";
    let line = "";
    for (let i = 0; i < 400; i++) {
      line += Math.random() < 0.5 ? "0" : "1";
      if (i % 8 === 7) line += " ";
    }
    const span = document.createElement("span");
    span.className = "stream-line";
    span.textContent = line + "   " + line;
    stream.appendChild(span);
  }
})();
