/* Aropass popup ocean adapter.
   Reuses the SAME battle-tested engine as Android's AsciiSharkCanvas:
   stackedlol/ascii-sharks (MIT, Copyright (c) 2026 drewdi), bundled locally
   in vendor/ascii-sharks.js. No hand-drawn approximation lives here. */
(() => {
  const canvas = document.getElementById("sea-art");
  const lib = window.AropassAsciiShark;
  if (!canvas || !lib || !lib.OceanEngine) return;

  // Mirrors SharkConfig.ocean() in Android's AsciiSharkCanvas.kt.
  const OCEAN = [
    { kind: "classic", size: 1.0 },
    { kind: "hammerhead", size: 0.76 },
    { kind: "greathammer", size: 0.82 },
    { kind: "mako", size: 0.66 },
    { kind: "tiger", size: 0.9 },
    { kind: "whale", size: 1.28 }
  ];
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
  let engine = null;
  let mode = "";

  function mount() {
    if (engine) { engine.destroy(); engine = null; }
    const next = document.body.dataset.view === "vault" ? "paper" : "dark";
    mode = next;
    // The graph-paper renderer is tuned for full-page art on desktop; in the small popup we keep unlocked surfaces clean and let the abyss art belong to the lock screen.
    canvas.style.opacity = next === "paper" ? "0" : "1";
    engine = new lib.OceanEngine(canvas, OCEAN, {
      theme: next,
      pointer: false,
      still: reduced.matches,
      clearCentre: false,
      contain: true
    });
  }

  const start = () => { if (!engine) requestAnimationFrame(mount); };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start, { once: true });
  else start();
  reduced.addEventListener("change", mount);
  new MutationObserver(() => {
    const next = document.body.dataset.view === "vault" ? "paper" : "dark";
    if (engine && next !== mode) mount();
  }).observe(document.body, { attributes: true, attributeFilter: ["data-view"] });
})();
