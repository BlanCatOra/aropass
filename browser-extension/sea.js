/* Aropass popup ocean — the Sharkode recipe, reused verbatim in spirit.
   Same MIT engine (stackedlol/ascii-sharks, (c) 2026 drewdi), same build.sh
   renderer/world refinements as challmy/Sharkode ThirdParty/SharkScene:
   four sharks, no prey fish, finer grid, subdued translucent pigments and
   a warm paper sheet (#f8f7f3). Local bundle, no network, CSP-safe. */
(() => {
  const canvas = document.getElementById("sea-art");
  const lib = window.AropassAsciiShark;
  if (!canvas || !lib || !lib.World || !lib.AsciiRenderer) return;

  const paint = new lib.AsciiRenderer(canvas);
  paint.setTheme("light");
  paint.setFontFamily("Menlo, Consolas, monospace");
  // Exact cast + parameters from Sharkode's ThirdParty/SharkScene/scene.ts.
  const world = new lib.World([
    { kind: "greathammer", size: 1.08 },
    { kind: "mako", size: 0.80 },
    { kind: "tiger", size: 0.73 },
    { kind: "thresher", size: 0.54 }
  ], 0, false, true);

  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
  let handle = 0;
  let last = undefined;
  let width = 0, height = 0;
  let active = true;
  let animate = true;

  function resize() {
    const r = canvas.getBoundingClientRect();
    const w = Math.max(1, Math.round(r.width || 500));
    const h = Math.max(1, Math.round(r.height || 280));
    if (w === width && h === height) return;
    width = w; height = h;
    // Sharkode scales the simulation grid 1.65x for finer cells, then lets
    // the canvas present it at CSS size. Device pixel ratio tops up crispness.
    const scale = 1.65;
    paint.resize(Math.round(w * scale), Math.round(h * scale), Math.min(1.8, (window.devicePixelRatio || 1) / scale));
    world.resize(Math.round(w * scale), Math.round(h * scale), paint.cellWidth, paint.cellHeight);
  }

  function draw(now) {
    handle = 0;
    resize();
    const elapsed = last === undefined ? 0 : Math.max(0, now - last);
    const dt = Math.min(0.08, elapsed / 1000);
    last = Math.max(last ?? now, now);
    if (!reduced.matches && active && animate) {
      const steps = Math.max(1, Math.ceil(dt * 80));
      for (let i = 0; i < steps; i++) world.step(dt * 1.32 / steps);
    }
    paint.render(world, dt);
    if (active && animate && !reduced.matches && !document.hidden) handle = requestAnimationFrame(draw);
  }

  function schedule() {
    cancelAnimationFrame(handle); handle = 0; last = undefined;
    if (document.hidden) return;
    if (reduced.matches) { resize(); paint.render(world, 0); return; } // one settled still frame
    handle = requestAnimationFrame(draw);
  }

  const sync = () => {
    active = document.body.dataset.view === "unlock" || document.body.dataset.view === "vault";
    animate = true;
    schedule();
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", sync, { once: true });
  else sync();
  window.addEventListener("resize", schedule);
  reduced.addEventListener("change", schedule);
  document.addEventListener("visibilitychange", schedule);
  new MutationObserver(schedule).observe(document.body, { attributes: true, attributeFilter: ["data-view"] });
})();
