/* A tiny ASCII ocean for the Aropass popup. Zero dependencies, CSP-safe.
   The large shark is the MIT-licensed ascii-sharks illustration style:
   quiet paper plotter in daylight, bioluminescent abyss while locked. */
(() => {
  const canvas = document.getElementById("sea-art");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
  const ART = [
    "                            ;'",
    "                             %%'",
    "                              .t;.               .oooo",
    "                               S;:S%              %8S8.",
    "                                ;:tt%t '..        XX%%S",
    "t'                            ''XSSS8SSX%XX8#.    %XSX%",
    " :;'               ;.''X8%8XX%%S%%S%SStt%tSX8S#X8't%ttt.",
    "  ::%'       ''8XXXSSt%Stttttt%8@%%@%8@8%Sttt%%%%SSSSS%tt.",
    "  'SXXtt%t%%%S%:;StS%ttSS%tSXSt88@@%8%@8%tStS%%X%SS%%S%;;t",
    " .@##88#@...'@@@@#@8@88X88#XXXSX8SX88SX8%SS%S%%S88St%t%%%.",
    "  %;%t             :.    '.'##@###@X#888XX##8@@@#.X%XS%.",
    " .%t                            ;%%%#@@##@@@.     SXS%%",
    " t.                             .%;%%%.            %%XXS",
    "                               '%t:t              .SXSS'",
    "                              '::.                ooooo",
    "                             .S'",
    "                             ."
  ];
  const schools = [
    { y: 0.17, speed: 18, dir: 1, start: 22, n: 9, glyph: "fishA", spread: 5.2, phase: 0.2 },
    { y: 0.31, speed: 11, dir: -1, start: 475, n: 6, glyph: "fishB", spread: 7.1, phase: 1.8 },
    { y: 0.86, speed: 9, dir: 1, start: 175, n: 7, glyph: "fishB", spread: 6.4, phase: 3.1 }
  ];
  let w = 0, h = 0, dpr = 1, lastW = 0;

  function resize() {
    w = canvas.clientWidth || 500;
    h = canvas.clientHeight || 280;
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    if (w !== lastW || canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      lastW = w;
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.textBaseline = "middle";
  }

  function palette(mode) {
    if (mode === "paper") {
      return {
        bright: "rgba(39, 48, 53, 0.32)", mid: "rgba(47, 78, 78, 0.25)", dim: "rgba(60, 74, 76, 0.15)",
        accent: "rgba(230, 74, 46, 0.62)", fish: "rgba(13, 124, 115, 0.56)", bubble: "rgba(13, 124, 115, 0.27)", shadow: "rgba(255, 253, 249, 0.42)"
      };
    }
    return {
      bright: "rgba(119, 235, 213, 0.86)", mid: "rgba(83, 190, 181, 0.55)", dim: "rgba(127, 195, 190, 0.24)",
      accent: "rgba(236, 190, 104, 0.95)", fish: "rgba(110, 218, 206, 0.72)", bubble: "rgba(130, 215, 210, 0.34)", shadow: "rgba(87, 217, 195, 0.10)"
    };
  }

  function glyphTint(ch, p, mode) {
    if ("@".includes(ch)) return p.accent;
    if ("#8%S".includes(ch)) return p.bright;
    if ("X%t&o0".includes(ch)) return p.mid;
    return p.dim;
  }

  function drawFish(t, p) {
    ctx.font = '500 11px "Cascadia Mono", Consolas, monospace';
    ctx.textAlign = "center";
    for (const s of schools) {
      const span = w + s.n * 17 + 80;
      const base = ((s.start + s.dir * t * 0.001 * s.speed) % span + span) % span - s.n * 17 - 40;
      const y0 = h * s.y;
      for (let i = 0; i < s.n; i++) {
        const x = base + i * 17 + Math.sin(t * 0.0018 + s.phase + i) * 3.2;
        const y = y0 + Math.sin(t * 0.0014 + s.phase + i * 0.52) * s.spread + Math.sin(t * 0.0007 + i) * 2.5;
        const lead = i === 0;
        const glyph = s.dir > 0 ? (lead ? "◁◁" : "‹") : (lead ? "▷▷" : "›");
        ctx.fillStyle = lead ? p.accent : p.fish;
        ctx.globalAlpha = lead ? 0.85 : 0.42 + 0.28 * Math.sin(s.phase + i * 0.8) ** 2;
        ctx.fillText(glyph, x, y);
      }
    }
    ctx.globalAlpha = 1;
  }

  function drawShark(t, p) {
    const fontSize = w < 440 ? 9 : 10;
    const lh = fontSize * 1.12;
    ctx.font = `600 ${fontSize}px "Cascadia Mono", Consolas, monospace`;
    ctx.textAlign = "left";
    const cw = ctx.measureText("M").width || fontSize * 0.602;
    const artW = Math.max(...ART.map(l => l.length)) * cw;
    const drift = reduced.matches ? 0 : Math.sin(t * 0.00022) * Math.min(24, Math.max(0, (w - artW) * 0.22));
    const bob = reduced.matches ? 0 : Math.sin(t * 0.0009) * 4.2;
    const x0 = (w - artW) / 2 - cw * 1.2 + drift;
    const y0 = h - ART.length * lh - 15 + bob;

    // A very soft sonar aura behind the animal, never a neon box.
    const cx = x0 + artW * 0.50, cy = y0 + ART.length * lh * 0.56;
    const aura = ctx.createRadialGradient(cx, cy, 4, cx, cy, artW * 0.55);
    if (document.body.dataset.view === "paper") {
      aura.addColorStop(0, "rgba(13, 124, 115, 0.055)"); aura.addColorStop(1, "rgba(13, 124, 115, 0)");
    } else {
      const pulse = 0.075 + 0.025 * Math.sin(t * 0.0017);
      aura.addColorStop(0, `rgba(60, 200, 190, ${pulse})`); aura.addColorStop(1, "rgba(60, 200, 190, 0)");
    }
    ctx.fillStyle = aura;
    ctx.fillRect(0, h - 280, w, 280);

    // Plotter grid: tiny ruled lines, fainter than the animal.
    ctx.font = `600 ${fontSize}px "Cascadia Mono", Consolas, monospace`;
    for (let row = 0; row < ART.length; row++) {
      const line = ART[row];
      const y = y0 + row * lh;
      for (let col = 0; col < line.length; col++) {
        const ch = line[col];
        if (ch === " ") continue;
        const wave = reduced.matches ? 0 : Math.sin(t * 0.0021 + col * 0.24 + row * 0.55) * 0.75;
        let color = glyphTint(ch, p, document.body.dataset.view);
        if (document.body.dataset.view !== "paper") {
          const shimmer = 0.82 + 0.18 * Math.sin(t * 0.0024 - col * 0.33 + row * 0.7);
          ctx.globalAlpha = shimmer;
        } else {
          ctx.globalAlpha = 1;
        }
        ctx.fillStyle = color;
        ctx.fillText(ch, x0 + col * cw, y + wave);
      }
    }
    ctx.globalAlpha = 1;

    // Rising bubbles drawn as punctuation, not glossy circles.
    if (!reduced.matches) {
      ctx.font = '500 9px "Cascadia Mono", Consolas, monospace';
      ctx.fillStyle = p.bubble;
      ctx.textAlign = "left";
      for (let i = 0; i < 9; i++) {
        const bx = (i * 71.3 + 33) % w + Math.sin(t * 0.0008 + i * 1.4) * 6;
        const life = ((t * (0.006 + (i % 3) * 0.002) + i * 53) % 170);
        const by = h - 8 - life;
        ctx.globalAlpha = Math.max(0, Math.sin(life / 170 * Math.PI));
        ctx.fillText(i % 3 === 0 ? "o" : i % 3 === 1 ? "°" : "·", bx, by);
      }
      ctx.globalAlpha = 1;
    }
  }

  function draw(t) {
    const mode = document.body.dataset.view === "vault" ? "paper" : "abyss";
    const p = palette(mode);
    ctx.clearRect(0, 0, w, h);
    drawFish(t, p);
    drawShark(t, p);
  }

  resize();
  let raf = 0;
  const start = performance.now();
  function loop(now) {
    resize();
    draw(now - start + 6000);
    raf = requestAnimationFrame(loop);
  }
  function restart() {
    cancelAnimationFrame(raf);
    if (reduced.matches) { resize(); draw(0); } else { raf = requestAnimationFrame(loop); }
  }
  restart();
  window.addEventListener("resize", () => { resize(); if (reduced.matches) draw(0); });
  if (reduced.addEventListener) reduced.addEventListener("change", restart);
  // popup.js flips body[data-view]; observe it without coupling the two scripts.
  new MutationObserver(() => { if (reduced.matches) draw(0); }).observe(document.body, { attributes: true, attributeFilter: ["data-view"] });
})();
