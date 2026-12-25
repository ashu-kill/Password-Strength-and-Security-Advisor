/* Cyber visuals: matrix rain background and count-up numbers. */
(function () {
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const c = document.createElement('canvas'); c.id = 'rain'; c.setAttribute('aria-hidden', 'true');
  document.body.prepend(c);
  const x = c.getContext('2d'), chars = '01アイウエオカキクケコサシスセソ<>/{}$#%=+'.split('');
  let w, h, drops;
  function size() {
    w = c.width = innerWidth; h = c.height = innerHeight;
    drops = Array(Math.floor(w / 16)).fill(0).map(() => Math.random() * h / 16);
  }
  function frame() {
    x.fillStyle = 'rgba(7,11,16,.14)'; x.fillRect(0, 0, w, h);
    x.fillStyle = '#39ff88'; x.font = '14px monospace';
    drops.forEach((d, i) => {
      x.fillText(chars[Math.random() * chars.length | 0], i * 16, d * 16);
      if (d * 16 > h && Math.random() > .975) drops[i] = 0;
      drops[i] += 1;
    });
  }
  size(); addEventListener('resize', size);
  if (reduce) { for (let i = 0; i < 30; i++) frame(); }
  else setInterval(() => { if (!document.hidden) frame(); }, 60);

  window.countUp = function (el, to, dec) {
    dec = dec || 0; const n = parseFloat(to);
    if (isNaN(n) || reduce) { el.textContent = isNaN(n) ? to : n.toFixed(dec); return; }
    const t0 = performance.now(), dur = 900;
    (function step(t) {
      const p = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - p, 3);
      el.textContent = (n * e).toFixed(dec);
      if (p < 1) requestAnimationFrame(step);
    })(t0);
  };
  document.addEventListener('DOMContentLoaded', () =>
    document.querySelectorAll('[data-count]').forEach(e => countUp(e, e.dataset.count, +e.dataset.dec || 0)));
})();
