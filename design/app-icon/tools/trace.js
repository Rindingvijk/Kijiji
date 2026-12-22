// Traces ink components out of the real kijiji logo raster (no redrawing).
// Input: <img id="src">, config in window.JOBS. Output: <pre id="out-<name>"> with JSON {loops:[d...], bbox}
(function () {
  const img = document.getElementById('src');
  const UP = 3; // upscale for smoother contours
  function run() {
    const results = {};
    for (const job of window.JOBS) {
      const [x0, y0, w, h] = job.crop;
      const W = w * UP, H = h * UP;
      const cv = document.createElement('canvas'); cv.width = W; cv.height = H;
      const cx = cv.getContext('2d'); cx.imageSmoothingEnabled = true; cx.imageSmoothingQuality = 'high';
      cx.drawImage(img, x0, y0, w, h, 0, 0, W, H);
      const px = cx.getImageData(0, 0, W, H).data;
      const ink = new Uint8Array(W * H);
      for (let i = 0; i < W * H; i++) {
        const r = px[i * 4], g = px[i * 4 + 1], b = px[i * 4 + 2];
        ink[i] = (0.299 * r + 0.587 * g + 0.114 * b) < job.thr ? 1 : 0;
      }
      // connected components (4-neighbour)
      const lab = new Int32Array(W * H); let next = 1; const comps = [];
      for (let s = 0; s < W * H; s++) {
        if (!ink[s] || lab[s]) continue;
        const st = [s]; lab[s] = next; let n = 0, minx = W, miny = H, maxx = 0, maxy = 0;
        while (st.length) {
          const p = st.pop(); n++; const x = p % W, y = (p / W) | 0;
          if (x < minx) minx = x; if (x > maxx) maxx = x; if (y < miny) miny = y; if (y > maxy) maxy = y;
          for (const q of [p - 1, p + 1, p - W, p + W]) {
            if (q < 0 || q >= W * H) continue;
            if ((q === p - 1 && x === 0) || (q === p + 1 && x === W - 1)) continue;
            if (ink[q] && !lab[q]) { lab[q] = next; st.push(q); }
          }
        }
        comps.push({ id: next, n, minx, miny, maxx, maxy }); next++;
      }
      let keep;
      if (job.mode === 'largest') keep = [comps.sort((a, b) => b.n - a.n)[0]];
      else keep = comps.filter((c) => c.n > job.minArea * UP * UP && c.minx > 1 && c.miny > 1 && c.maxx < W - 2 && c.maxy < H - 2);
      const ids = new Set(keep.map((c) => c.id));
      const m = (x, y) => (x >= 0 && y >= 0 && x < W && y < H && ids.has(lab[y * W + x])) ? 1 : 0;
      // marching squares -> segments on pixel-corner grid
      const segs = new Map(); const key = (x, y) => x + ',' + y;
      const add = (ax, ay, bx, by) => { segs.set(key(ax, ay), [bx, by]); };
      for (let y = -1; y < H; y++) for (let x = -1; x < W; x++) {
        // edges between pixel (x,y) inside and neighbour outside, oriented clockwise around ink
        if (m(x, y) && !m(x, y - 1) && y >= 0) add(x, y, x + 1, y);
        if (m(x, y) && !m(x + 1, y)) add(x + 1, y, x + 1, y + 1);
        if (m(x, y) && !m(x, y + 1)) add(x + 1, y + 1, x, y + 1);
        if (m(x, y) && !m(x - 1, y)) add(x, y + 1, x, y);
      }
      // link into loops
      const loops = [];
      const used = new Set();
      for (const [k0] of segs) {
        if (used.has(k0)) continue;
        const loop = []; let k = k0;
        while (!used.has(k) && segs.has(k)) {
          used.add(k); const [a, b] = k.split(',').map(Number); loop.push([a, b]);
          const nx = segs.get(k); k = key(nx[0], nx[1]);
        }
        if (loop.length > 8) loops.push(loop);
      }
      // smooth (box average) + simplify (RDP)
      function smooth(pts, r) {
        const n = pts.length, out = [];
        for (let i = 0; i < n; i++) { let sx = 0, sy = 0; for (let j = -r; j <= r; j++) { const p = pts[(i + j + n) % n]; sx += p[0]; sy += p[1]; } out.push([sx / (2 * r + 1), sy / (2 * r + 1)]); }
        return out;
      }
      function rdp(pts, eps) {
        if (pts.length < 3) return pts;
        let dmax = 0, idx = 0; const [a, b] = [pts[0], pts[pts.length - 1]];
        const dx = b[0] - a[0], dy = b[1] - a[1], L = Math.hypot(dx, dy) || 1;
        for (let i = 1; i < pts.length - 1; i++) { const d = Math.abs(dy * pts[i][0] - dx * pts[i][1] + b[0] * a[1] - b[1] * a[0]) / L; if (d > dmax) { dmax = d; idx = i; } }
        if (dmax <= eps) return [a, b];
        return rdp(pts.slice(0, idx + 1), eps).slice(0, -1).concat(rdp(pts.slice(idx), eps));
      }
      const T = (p) => [(p[0] / UP + x0), (p[1] / UP + y0)];
      const out = loops.map((lp) => {
        let s = smooth(lp, 3);
        const half = Math.floor(s.length / 2);
        s = rdp(s.slice(0, half + 1), 0.9).slice(0, -1).concat(rdp(s.slice(half), 0.9)).slice(0, -1);
        const P = s.map(T);
        // quadratic smoothing through midpoints
        const n = P.length; const mid = (i) => [(P[i][0] + P[(i + 1) % n][0]) / 2, (P[i][1] + P[(i + 1) % n][1]) / 2];
        const f = (v) => v.toFixed(2);
        let d = `M${f(mid(n - 1)[0])} ${f(mid(n - 1)[1])}`;
        for (let i = 0; i < n; i++) { const q = mid(i); d += ` Q${f(P[i][0])} ${f(P[i][1])} ${f(q[0])} ${f(q[1])}`; }
        let area = 0; for (let i = 0; i < n; i++) { const a = P[i], b = P[(i + 1) % n]; area += a[0] * b[1] - b[0] * a[1]; }
        return { d: d + ' Z', area: area / 2 };
      });
      const bb = keep.reduce((acc, c) => [Math.min(acc[0], c.minx), Math.min(acc[1], c.miny), Math.max(acc[2], c.maxx), Math.max(acc[3], c.maxy)], [W, H, 0, 0]);
      results[job.name] = { loops: out, bbox: [bb[0] / UP + x0, bb[1] / UP + y0, (bb[2] + 1) / UP + x0, (bb[3] + 1) / UP + y0], comps: keep.length };
    }
    const pre = document.createElement('pre'); pre.id = 'result'; pre.textContent = JSON.stringify(results); document.body.appendChild(pre);
  }
  if (img.complete) run(); else img.onload = run;
})();
