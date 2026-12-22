// Rasterises SVG strings (window.SVGS) to PNG for every job in window.JOBS.
// Images are written during parsing (document.write) so they delay the load event; drawing happens on load.
// Output: <pre id="out"> with one "path<TAB>base64" line per job.
(function () {
  const enc = (s) => btoa(unescape(encodeURIComponent(s)));
  window.JOBS.forEach((j, i) => {
    const svg = window.SVGS[j.k].replace(/width="[^"]*" height="[^"]*"/, `width="${j.w}" height="${j.h}"`);
    document.write(`<img id="j${i}" style="display:none" width="${j.w}" height="${j.h}" src="data:image/svg+xml;base64,${enc(svg)}">`);
  });
  window.addEventListener('load', () => {
    const lines = [];
    window.JOBS.forEach((j, i) => {
      try {
        const img = document.getElementById('j' + i);
        const c = document.createElement('canvas'); c.width = j.w; c.height = j.h;
        const x = c.getContext('2d'); x.imageSmoothingEnabled = true; x.imageSmoothingQuality = 'high';
        x.drawImage(img, 0, 0, j.w, j.h);
        lines.push(j.p + '|' + c.toDataURL('image/png').slice(22));
      } catch (e) { lines.push('ERROR|' + j.p + ' ' + (e && e.message ? e.message : e)); }
    });
    window.JOBS.forEach((j, i) => document.getElementById('j' + i).remove());
    const pre = document.createElement('pre'); pre.id = 'out'; pre.textContent = lines.join('\n'); document.body.appendChild(pre);
  });
})();

