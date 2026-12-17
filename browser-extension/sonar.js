/* One-shot sonar swell from the control that caused the change.
   Inspired by the *principle* of Sharkode's DistortionWavesKit (a wave is
   born at the trigger, pulls attention briefly, then leaves a live screen);
   not its Metal shader and not a persistent glass/refraction effect. Aropass
   needs something quicker and quieter: a 333 ms tasteful ring on paper. */
(() => {
  const node = document.getElementById("sonar-sweep");
  if (!node) return;
  let timer = 0;
  window.playSonarSweep = (clientX, clientY) => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    clearTimeout(timer);
    node.classList.remove("play");
    void node.offsetWidth;
    node.style.setProperty("--sx", `${Math.round(clientX)}px`);
    node.style.setProperty("--sy", `${Math.round(clientY)}px`);
    node.classList.add("play");
    timer = setTimeout(() => node.classList.remove("play"), 430);
  };
})();
