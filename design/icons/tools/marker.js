// kijiji stift-converter
// Turns uniform-stroke line icons (svg-lijn/) into filled "marker" outlines with
// variable line width (svg-stift/). Runs inside headless Edge/Chrome (see build.ps1);
// results are written into <pre id="out-NAME"> elements and collected by the script.
//
// Deterministic: the same input always produces the same output (seeded per icon name).
// Optional per icon: data-wobble="1" on the root <svg> adds a gentle hand-drawn
// displacement (used for icons imported from geometric packages such as Tabler).
(function () {
  const BASE = 3.6;          // average marker width in 48-grid units (lijn-versie = 3.5)
  const REF = 3.5;           // reference source stroke width
  const STEP = 0.6;          // sample spacing in grid units
  const WOBBLE = 0.55;       // max hand-drawn displacement (units) when data-wobble="1"
  const r1 = (v) => Math.round(v * 10) / 10;
  const NS = 'http://www.w3.org/2000/svg';

  function rng(seed) { return function () { seed = (seed * 16807) % 2147483647; return (seed - 1) / 2147483646; }; }
  function hash(s) { let h = 7; for (const c of s) h = (h * 31 + c.charCodeAt(0)) % 2147483647; return h || 1; }
  function apply(m, p) { return { x: m.a * p.x + m.c * p.y + m.e, y: m.b * p.x + m.d * p.y + m.f }; }

  // ---- path normalisation: any SVG path -> list of absolute subpaths -------------
  function toAbsSubpaths(d) {
    const re = /([MmLlHhVvCcSsQqTtAaZz])|(-?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)/g;
    const t = []; let m;
    while ((m = re.exec(d))) t.push(m[1] !== undefined ? m[1] : parseFloat(m[2]));
    const subs = []; let cur = null, cmd = null, i = 0, cx = 0, cy = 0, sx = 0, sy = 0;
    const n = () => t[i++];
    while (i < t.length) {
      if (typeof t[i] === 'string') cmd = t[i++];
      if (!cmd) break;
      const rel = cmd !== cmd.toUpperCase(), C = cmd.toUpperCase();
      if (C === 'Z') { if (cur) { cur.push('Z'); subs.push(cur.join(' ')); cur = null; } cx = sx; cy = sy; cmd = null; continue; }
      if (typeof t[i] !== 'number') { i++; continue; }
      if (C === 'M') {
        let x = n(), y = n(); if (rel) { x += cx; y += cy; }
        if (cur) subs.push(cur.join(' '));
        cur = ['M', x, y]; cx = sx = x; cy = sy = y; cmd = rel ? 'l' : 'L'; continue;
      }
      if (!cur) cur = ['M', cx, cy];
      if (C === 'L' || C === 'T') { let x = n(), y = n(); if (rel) { x += cx; y += cy; } cur.push(C, x, y); cx = x; cy = y; }
      else if (C === 'H') { let x = n(); if (rel) x += cx; cur.push('L', x, cy); cx = x; }
      else if (C === 'V') { let y = n(); if (rel) y += cy; cur.push('L', cx, y); cy = y; }
      else if (C === 'C' || C === 'S' || C === 'Q') {
        const k = C === 'C' ? 6 : 4; const a = []; for (let j = 0; j < k; j++) a.push(n());
        if (rel) for (let j = 0; j < k; j += 2) { a[j] += cx; a[j + 1] += cy; }
        cur.push(C, ...a); cx = a[k - 2]; cy = a[k - 1];
      } else if (C === 'A') {
        const a = [n(), n(), n(), n(), n(), n(), n()]; if (rel) { a[5] += cx; a[6] += cy; }
        cur.push('A', ...a); cx = a[5]; cy = a[6];
      }
    }
    if (cur) subs.push(cur.join(' '));
    return subs;
  }

  // ---- basic shapes -> path data ---------------------------------------------------
  const num = (el, a) => parseFloat(el.getAttribute(a) || '0');
  function shapeToD(el) {
    switch (el.tagName) {
      case 'path': return el.getAttribute('d') || '';
      case 'circle': { const cx = num(el, 'cx'), cy = num(el, 'cy'), r = num(el, 'r');
        return `M${cx - r} ${cy} A${r} ${r} 0 1 0 ${cx + r} ${cy} A${r} ${r} 0 1 0 ${cx - r} ${cy} Z`; }
      case 'ellipse': { const cx = num(el, 'cx'), cy = num(el, 'cy'), rx = num(el, 'rx'), ry = num(el, 'ry');
        return `M${cx - rx} ${cy} A${rx} ${ry} 0 1 0 ${cx + rx} ${cy} A${rx} ${ry} 0 1 0 ${cx - rx} ${cy} Z`; }
      case 'line': return `M${num(el, 'x1')} ${num(el, 'y1')} L${num(el, 'x2')} ${num(el, 'y2')}`;
      case 'polyline': case 'polygon': {
        const p = (el.getAttribute('points') || '').trim().split(/[\s,]+/).map(Number);
        let d = `M${p[0]} ${p[1]}`; for (let k = 2; k + 1 < p.length; k += 2) d += ` L${p[k]} ${p[k + 1]}`;
        return el.tagName === 'polygon' ? d + ' Z' : d; }
      case 'rect': {
        const x = num(el, 'x'), y = num(el, 'y'), w = num(el, 'width'), h = num(el, 'height');
        let rx = Math.min(num(el, 'rx') || num(el, 'ry'), w / 2), ry = Math.min(num(el, 'ry') || rx, h / 2);
        if (!rx) return `M${x} ${y} H${x + w} V${y + h} H${x} Z`;
        return `M${x + rx} ${y} H${x + w - rx} A${rx} ${ry} 0 0 1 ${x + w} ${y + ry} V${y + h - ry} A${rx} ${ry} 0 0 1 ${x + w - rx} ${y + h}` +
          ` H${x + rx} A${rx} ${ry} 0 0 1 ${x} ${y + h - ry} V${y + ry} A${rx} ${ry} 0 0 1 ${x + rx} ${y} Z`; }
    }
    return '';
  }

  // ---- sampling, width & outline -------------------------------------------------------
  function sample(svg, d, m) {
    const el = document.createElementNS(NS, 'path');
    el.setAttribute('d', d); svg.appendChild(el);
    const L = el.getTotalLength();
    const cnt = Math.max(8, Math.ceil(L / STEP));
    const pts = [];
    for (let i = 0; i <= cnt; i++) pts.push(apply(m, el.getPointAtLength((L * i) / cnt)));
    svg.removeChild(el);
    const a = pts[0], b = pts[pts.length - 1];
    const closed = /z\s*$/i.test(d) || (pts.length > 8 && Math.hypot(a.x - b.x, a.y - b.y) < 0.05);
    if (closed) pts.pop();
    return { pts, closed };
  }

  function arcLengths(pts) {
    const cum = [0];
    for (let i = 1; i < pts.length; i++) cum.push(cum[i - 1] + Math.hypot(pts[i].x - pts[i - 1].x, pts[i].y - pts[i - 1].y));
    return cum;
  }

  function widths(pts, closed, rand, scale) {
    const cum = arcLengths(pts), L = cum[cum.length - 1] || 1;
    const p1 = rand() * 6.28, p2 = rand() * 6.28, per1 = 28 + rand() * 20, per2 = 11 + rand() * 5;
    const startT = 0.5 + rand() * 0.2, endT = 0.45 + rand() * 0.2;
    return cum.map((s) => {
      let f = 1 + 0.2 * Math.sin((6.283 * s) / per1 + p1) + 0.05 * Math.sin((6.283 * s) / per2 + p2);
      if (!closed) {
        const a = Math.min(1, s / 3.2), b = Math.min(1, (L - s) / 3.2);
        f *= (startT + (1 - startT) * a) * (endT + (1 - endT) * b);
      }
      return Math.max(1.6, BASE * f * scale);
    });
  }

  function normals(pts, closed) {
    const n = pts.length;
    return pts.map((p, i) => {
      let a = pts[i - 1], b = pts[i + 1];
      if (closed) { a = pts[(i - 1 + n) % n]; b = pts[(i + 1) % n]; }
      a = a || p; b = b || p;
      const dx = b.x - a.x, dy = b.y - a.y, l = Math.hypot(dx, dy) || 1;
      return { x: -dy / l, y: dx / l };
    });
  }

  function wobble(pts, closed, rand) {
    const cum = arcLengths(pts), L = cum[cum.length - 1] || 1;
    let per = 22 + rand() * 14; if (closed) per = L / Math.max(1, Math.round(L / per));
    const ph = rand() * 6.28, ph2 = rand() * 6.28, nr = normals(pts, closed);
    return pts.map((p, i) => {
      const s = cum[i];
      const o = WOBBLE * (0.75 * Math.sin((6.283 * s) / per + ph) + 0.25 * Math.sin((6.283 * s * 2) / per + ph2));
      return { x: p.x + nr[i].x * o, y: p.y + nr[i].y * o };
    });
  }

  const ring = (pts) => 'M' + pts.map((p) => r1(p.x) + ' ' + r1(p.y)).join(' L') + ' Z';
  function circlePts(c, r, a0, a1, k) {
    const out = [];
    for (let i = 0; i <= k; i++) { const a = a0 + ((a1 - a0) * i) / k; out.push({ x: c.x + r * Math.cos(a), y: c.y + r * Math.sin(a) }); }
    return out;
  }

  function outline(pts, closed, w) {
    const nr = normals(pts, closed);
    const left = pts.map((p, i) => ({ x: p.x + (nr[i].x * w[i]) / 2, y: p.y + (nr[i].y * w[i]) / 2 }));
    const right = pts.map((p, i) => ({ x: p.x - (nr[i].x * w[i]) / 2, y: p.y - (nr[i].y * w[i]) / 2 }));
    if (closed) return ring(left) + ' ' + ring(right.slice().reverse());
    const n = pts.length;
    const aEnd = Math.atan2(nr[n - 1].y, nr[n - 1].x), aStart = Math.atan2(-nr[0].y, -nr[0].x);
    const capEnd = circlePts(pts[n - 1], w[n - 1] / 2, aEnd, aEnd - Math.PI, 8);
    const capStart = circlePts(pts[0], w[0] / 2, aStart, aStart - Math.PI, 8);
    return ring(left.concat(capEnd, right.slice().reverse(), capStart));
  }

  function corners(pts, closed, w) {
    const out = [], n = pts.length;
    for (let i = 1; i < n - 1 || (closed && i < n); i++) {
      const a = pts[(i - 1 + n) % n], p = pts[i], b = pts[(i + 1) % n];
      const t1 = Math.atan2(p.y - a.y, p.x - a.x), t2 = Math.atan2(b.y - p.y, b.x - p.x);
      let da = Math.abs(t2 - t1); if (da > Math.PI) da = 2 * Math.PI - da;
      if (da > 0.35) out.push(ring(circlePts(p, w[i] / 2, 0, 2 * Math.PI, 12).slice(0, -1)));
    }
    return out;
  }

  const isFilled = (el) => el.getAttribute('fill') === 'currentColor' && el.getAttribute('stroke') === 'none';

  document.querySelectorAll('svg[data-name]').forEach((svg) => {
    const name = svg.dataset.name, wob = svg.dataset.wobble === '1';
    const rand = rng(hash(name));
    const bodies = [], extras = [];
    svg.querySelectorAll('path, circle, ellipse, rect, line, polyline, polygon').forEach((el) => {
      if (el.getAttribute('stroke') === 'none' && !isFilled(el)) return; // invisible helpers (e.g. Tabler bbox)
      const m = el.getCTM();
      const ctmScale = Math.sqrt(Math.abs(m.a * m.d - m.b * m.c));
      if (isFilled(el) && el.tagName === 'circle') {
        const c = apply(m, { x: num(el, 'cx'), y: num(el, 'cy') });
        extras.push(`<circle cx="${r1(c.x)}" cy="${r1(c.y)}" r="${r1(num(el, 'r') * ctmScale * 1.05)}"/>`);
        return;
      }
      const sw = parseFloat(getComputedStyle(el).strokeWidth) || REF;
      const scale = (sw * ctmScale) / REF;
      toAbsSubpaths(shapeToD(el)).forEach((d) => {
        let { pts, closed } = sample(svg, d, m);
        if (wob) pts = wobble(pts, closed, rand);
        const w = widths(pts, closed, rand, scale);
        bodies.push(`<path d="${outline(pts, closed, w)}"/>`);
        const cs = corners(pts, closed, w);
        if (cs.length) extras.push(`<path d="${cs.join(' ')}"/>`);
      });
    });
    const src = svg.dataset.source ? ` data-source="${svg.dataset.source}"` : '';
    document.getElementById('out-' + name).textContent =
      `<svg xmlns="${NS}" viewBox="0 0 48 48" width="48" height="48" fill="currentColor" fill-rule="nonzero"${src}>\n  ` +
      bodies.concat(extras).join('\n  ') + `\n</svg>\n`;
  });
})();
