(function (root) {
  "use strict";

  const TILE_SIZE = 256;
  const MIN_SERVER_ZOOM = 10;
  const MAX_SERVER_ZOOM = 17;
  const MAX_MERCATOR_LAT = 85.0511;
  const METERS_PER_DEGREE_LAT = 111320.0;

  const RADIUS_PRESETS = Object.freeze([
    Object.freeze({ radiusMeters: 500, label: "500 m", minZoom: 15, defaultZoom: 16, maxZoom: 17 }),
    Object.freeze({ radiusMeters: 1000, label: "1 km", minZoom: 14, defaultZoom: 15, maxZoom: 17 }),
    Object.freeze({ radiusMeters: 5000, label: "5 km", minZoom: 12, defaultZoom: 13, maxZoom: 17 }),
    Object.freeze({ radiusMeters: 10000, label: "10 km", minZoom: 11, defaultZoom: 13, maxZoom: 17 }),
  ]);

  function getRadiusPreset(radiusMeters) {
    const num = Number(radiusMeters);
    for (let i = 0; i < RADIUS_PRESETS.length; i += 1) {
      if (RADIUS_PRESETS[i].radiusMeters === num) {
        return RADIUS_PRESETS[i];
      }
    }
    return RADIUS_PRESETS[2]; // Default 5 km
  }

  function clampLat(lat) {
    if (!Number.isFinite(lat)) return 0;
    return Math.max(-MAX_MERCATOR_LAT, Math.min(MAX_MERCATOR_LAT, lat));
  }

  function clampLon(lon) {
    if (!Number.isFinite(lon)) return 0;
    return Math.max(-180, Math.min(180, lon));
  }

  function round5(val) {
    return Math.round(val * 100000) / 100000;
  }

  function deriveBoundingBox(centerLat, centerLon, radiusMeters) {
    const cLat = clampLat(Number(centerLat));
    const cLon = clampLon(Number(centerLon));
    const rMeters = Math.max(500, Math.min(10000, Number(radiusMeters) || 5000));
    const cosLat = Math.max(Math.cos((cLat * Math.PI) / 180), 0.1);
    const latDelta = Math.min(0.5, rMeters / METERS_PER_DEGREE_LAT);
    const lonDelta = Math.min(0.5, rMeters / (METERS_PER_DEGREE_LAT * cosLat));

    const minLat = round5(clampLat(cLat - latDelta));
    const maxLat = round5(clampLat(cLat + latDelta));
    const minLon = round5(clampLon(cLon - lonDelta));
    const maxLon = round5(clampLon(cLon + lonDelta));
    const preset = getRadiusPreset(rMeters);

    return {
      min_lat: minLat,
      min_lon: minLon,
      max_lat: maxLat,
      max_lon: maxLon,
      center_lat: round5(cLat),
      center_lon: round5(cLon),
      radius_meters: preset.radiusMeters,
      min_zoom: preset.minZoom,
      default_zoom: preset.defaultZoom,
      max_zoom: preset.maxZoom,
    };
  }

  function latLonToWorldPx(lat, lon, zoom) {
    const cLat = clampLat(lat);
    const cLon = clampLon(lon);
    const scale = TILE_SIZE * Math.pow(2, zoom);
    const x = ((cLon + 180) / 360) * scale;
    const sinLat = Math.sin((cLat * Math.PI) / 180);
    const y = (0.5 - Math.log((1 + sinLat) / (1 - sinLat)) / (4 * Math.PI)) * scale;
    return { x, y };
  }

  function worldPxToLatLon(px, py, zoom) {
    const scale = TILE_SIZE * Math.pow(2, zoom);
    const lon = (px / scale) * 360 - 180;
    const n = Math.PI - (2 * Math.PI * py) / scale;
    const lat = (180 / Math.PI) * Math.atan(0.5 * (Math.exp(n) - Math.exp(-n)));
    return {
      lat: round5(clampLat(lat)),
      lon: round5(clampLon(lon)),
    };
  }

  function buildTileUrl(z, x, y) {
    const zi = Math.trunc(z);
    const xi = Math.trunc(x);
    const yi = Math.trunc(y);
    if (zi < MIN_SERVER_ZOOM || zi > MAX_SERVER_ZOOM) return null;
    const maxCoord = Math.pow(2, zi);
    if (xi < 0 || xi >= maxCoord || yi < 0 || yi >= maxCoord) return null;
    return "/tiles/" + String(zi) + "/" + String(xi) + "/" + String(yi) + ".png";
  }

  function createMapPicker(container, options) {
    const opts = options || {};
    const onPickLocation = typeof opts.onPickLocation === "function" ? opts.onPickLocation : null;
    const onSelectPin = typeof opts.onSelectPin === "function" ? opts.onSelectPin : null;
    const isMini = Boolean(opts.mini);

    const state = {
      centerLat: typeof opts.centerLat === "number" ? opts.centerLat : -1.1475,
      centerLon: typeof opts.centerLon === "number" ? opts.centerLon : 36.9605,
      viewLat: typeof opts.centerLat === "number" ? opts.centerLat : -1.1475,
      viewLon: typeof opts.centerLon === "number" ? opts.centerLon : 36.9605,
      radiusMeters: typeof opts.radiusMeters === "number" ? opts.radiusMeters : 5000,
      minZoom: typeof opts.minZoom === "number" ? opts.minZoom : 12,
      maxZoom: typeof opts.maxZoom === "number" ? opts.maxZoom : 17,
      defaultZoom: typeof opts.defaultZoom === "number" ? opts.defaultZoom : 13,
      zoom: typeof opts.zoom === "number" ? opts.zoom : 13,
      tileProxyEnabled: opts.tileProxyEnabled !== false,
      allowPick: opts.allowPick !== false,
      pickMode: opts.pickMode || "center", // "center" | "storefront"
      pickedPin: opts.pickedPin || null, // { lat, lon }
      pins: Array.isArray(opts.pins) ? opts.pins : [],
      selectedPinId: null,
      hoveredPin: null,
    };

    // Bounded in-RAM tile image cache (max 160 tiles)
    const tileCache = new Map();
    const MAX_TILE_CACHE = 160;

    function getCachedTile(z, x, y) {
      const url = buildTileUrl(z, x, y);
      if (!url) return null;
      const existing = tileCache.get(url);
      if (existing) return existing;

      if (tileCache.size >= MAX_TILE_CACHE) {
        const oldestKey = tileCache.keys().next().value;
        if (oldestKey) tileCache.delete(oldestKey);
      }

      const entry = { status: "loading", img: null };
      tileCache.set(url, entry);

      if (!state.tileProxyEnabled || typeof Image === "undefined") {
        entry.status = "disabled";
        return entry;
      }

      const img = new Image();
      img.decoding = "async";
      img.addEventListener("load", function () {
        entry.status = "loaded";
        entry.img = img;
        scheduleRender();
      });
      img.addEventListener("error", function () {
        entry.status = "error";
        scheduleRender();
      });
      img.src = url;
      return entry;
    }

    // Build DOM strictly via createElement/textContent/addEventListener
    const widget = document.createElement("div");
    widget.className = "map-widget";

    const canvas = document.createElement("canvas");
    canvas.className = isMini ? "map-canvas map-canvas-mini" : "map-canvas";
    canvas.setAttribute("role", "application");
    canvas.setAttribute(
      "aria-label",
      isMini
        ? "Interactive storefront location picker map"
        : "Interactive Local Bitcoin Map. Drag to pan, click to set community center.",
    );

    const zoomBadge = document.createElement("div");
    zoomBadge.className = "map-zoom-badge";

    const controls = document.createElement("div");
    controls.className = "map-controls";

    const zoomInBtn = document.createElement("button");
    zoomInBtn.type = "button";
    zoomInBtn.className = "map-ctrl-btn";
    zoomInBtn.setAttribute("aria-label", "Zoom in");
    zoomInBtn.textContent = "+";

    const zoomOutBtn = document.createElement("button");
    zoomOutBtn.type = "button";
    zoomOutBtn.className = "map-ctrl-btn";
    zoomOutBtn.setAttribute("aria-label", "Zoom out");
    zoomOutBtn.textContent = "\u2212";

    const centerBtn = document.createElement("button");
    centerBtn.type = "button";
    centerBtn.className = "map-ctrl-btn";
    centerBtn.setAttribute("aria-label", "Center on community");
    centerBtn.setAttribute("title", "Center on community");
    const centerIcon = document.createElement("img");
    centerIcon.src = "icons/location.svg";
    centerIcon.alt = "";
    centerIcon.className = "icon icon-sm";
    centerIcon.setAttribute("aria-hidden", "true");
    centerBtn.appendChild(centerIcon);

    controls.appendChild(zoomInBtn);
    controls.appendChild(zoomOutBtn);
    controls.appendChild(centerBtn);

    const hoverTip = document.createElement("div");
    hoverTip.className = "map-hover-tip is-hidden";

    const attribution = document.createElement("div");
    attribution.className = "map-attribution";
    attribution.textContent = "\u00A9 OpenStreetMap contributors";

    widget.appendChild(canvas);
    widget.appendChild(zoomBadge);
    widget.appendChild(controls);
    widget.appendChild(hoverTip);
    widget.appendChild(attribution);
    container.replaceChildren(widget);

    let rafId = 0;
    let cssWidth = 640;
    let cssHeight = isMini ? 260 : 460;
    let screenPins = [];

    function scheduleRender() {
      if (rafId) return;
      rafId = window.requestAnimationFrame(function () {
        rafId = 0;
        render();
      });
    }

    function syncCanvasSize() {
      const rect = canvas.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        cssWidth = Math.round(rect.width);
        cssHeight = Math.round(rect.height);
      }
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const targetW = Math.round(cssWidth * dpr);
      const targetH = Math.round(cssHeight * dpr);
      if (canvas.width !== targetW || canvas.height !== targetH) {
        canvas.width = targetW;
        canvas.height = targetH;
      }
    }

    function latLonToScreen(lat, lon) {
      const viewPx = latLonToWorldPx(state.viewLat, state.viewLon, state.zoom);
      const ptPx = latLonToWorldPx(lat, lon, state.zoom);
      return {
        x: cssWidth / 2 + (ptPx.x - viewPx.x),
        y: cssHeight / 2 + (ptPx.y - viewPx.y),
      };
    }

    function screenToLatLon(sx, sy) {
      const viewPx = latLonToWorldPx(state.viewLat, state.viewLon, state.zoom);
      return worldPxToLatLon(viewPx.x + (sx - cssWidth / 2), viewPx.y + (sy - cssHeight / 2), state.zoom);
    }

    function drawFallbackGrid(ctx, drawX, drawY) {
      ctx.fillStyle = "#F5EFE6";
      ctx.fillRect(drawX, drawY, TILE_SIZE, TILE_SIZE);
      ctx.strokeStyle = "#E7DDCB";
      ctx.lineWidth = 1;
      ctx.strokeRect(drawX + 0.5, drawY + 0.5, TILE_SIZE - 1, TILE_SIZE - 1);
      ctx.beginPath();
      ctx.moveTo(drawX + TILE_SIZE / 2, drawY);
      ctx.lineTo(drawX + TILE_SIZE / 2, drawY + TILE_SIZE);
      ctx.moveTo(drawX, drawY + TILE_SIZE / 2);
      ctx.lineTo(drawX + TILE_SIZE, drawY + TILE_SIZE / 2);
      ctx.stroke();
    }

    function render() {
      syncCanvasSize();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const ctx = canvas.getContext("2d");
      if (!ctx) return;

      ctx.save();
      ctx.scale(dpr, dpr);

      // Warm paper backdrop
      ctx.fillStyle = "#F5EFE6";
      ctx.fillRect(0, 0, cssWidth, cssHeight);

      const z = Math.max(MIN_SERVER_ZOOM, Math.min(MAX_SERVER_ZOOM, Math.round(state.zoom)));
      const viewPx = latLonToWorldPx(state.viewLat, state.viewLon, z);
      const topLeftX = viewPx.x - cssWidth / 2;
      const topLeftY = viewPx.y - cssHeight / 2;

      const startTileX = Math.floor(topLeftX / TILE_SIZE);
      const endTileX = Math.floor((topLeftX + cssWidth) / TILE_SIZE);
      const startTileY = Math.floor(topLeftY / TILE_SIZE);
      const endTileY = Math.floor((topLeftY + cssHeight) / TILE_SIZE);
      const maxTile = Math.pow(2, z);

      let missingTileCount = 0;

      for (let tx = startTileX; tx <= endTileX; tx += 1) {
        for (let ty = startTileY; ty <= endTileY; ty += 1) {
          const drawX = Math.floor(tx * TILE_SIZE - topLeftX);
          const drawY = Math.floor(ty * TILE_SIZE - topLeftY);
          if (tx < 0 || tx >= maxTile || ty < 0 || ty >= maxTile) {
            drawFallbackGrid(ctx, drawX, drawY);
            continue;
          }
          const tile = getCachedTile(z, tx, ty);
          if (tile && tile.status === "loaded" && tile.img) {
            ctx.drawImage(tile.img, drawX, drawY, TILE_SIZE, TILE_SIZE);
          } else {
            drawFallbackGrid(ctx, drawX, drawY);
            if (!tile || tile.status !== "loaded") {
              missingTileCount += 1;
            }
          }
        }
      }

      // Draw derived community bounding box & radius ring
      const bbox = deriveBoundingBox(state.centerLat, state.centerLon, state.radiusMeters);
      const nw = latLonToScreen(bbox.max_lat, bbox.min_lon);
      const se = latLonToScreen(bbox.min_lat, bbox.max_lon);
      const boxW = Math.max(2, se.x - nw.x);
      const boxH = Math.max(2, se.y - nw.y);

      ctx.save();
      ctx.fillStyle = "rgba(249, 197, 61, 0.10)";
      ctx.fillRect(nw.x, nw.y, boxW, boxH);
      ctx.strokeStyle = "rgba(247, 147, 26, 0.72)";
      ctx.lineWidth = 2;
      ctx.setLineDash([7, 5]);
      ctx.strokeRect(nw.x, nw.y, boxW, boxH);
      ctx.restore();

      // Radius ring ellipse inscribed in bbox
      const centerPt = latLonToScreen(state.centerLat, state.centerLon);
      const rx = Math.max(4, boxW / 2);
      const ry = Math.max(4, boxH / 2);
      ctx.save();
      ctx.beginPath();
      ctx.ellipse(centerPt.x, centerPt.y, rx, ry, 0, 0, Math.PI * 2);
      ctx.fillStyle = "rgba(247, 147, 26, 0.08)";
      ctx.fill();
      ctx.strokeStyle = "#1E1512";
      ctx.lineWidth = 1.75;
      ctx.setLineDash([4, 4]);
      ctx.stroke();
      ctx.restore();

      // Draw merchant pins (OSM external first, then Verified Kijiji on top)
      screenPins = [];
      const orderedPins = [
        ...state.pins.filter((p) => !p.verified),
        ...state.pins.filter((p) => p.verified),
      ];

      for (let i = 0; i < orderedPins.length; i += 1) {
        const pin = orderedPins[i];
        if (!Number.isFinite(pin.lat) || !Number.isFinite(pin.lon)) continue;
        const pt = latLonToScreen(pin.lat, pin.lon);
        if (pt.x < -24 || pt.x > cssWidth + 24 || pt.y < -24 || pt.y > cssHeight + 24) {
          continue;
        }
        const isSelected = state.selectedPinId !== null && pin.id === state.selectedPinId;
        const isHovered = state.hoveredPin !== null && pin.id === state.hoveredPin.id;
        const radius = pin.verified ? (isSelected || isHovered ? 11 : 9) : isSelected || isHovered ? 9.5 : 7.5;

        screenPins.push({ pin, x: pt.x, y: pt.y, radius: radius + 5 });

        if (isSelected || isHovered) {
          ctx.beginPath();
          ctx.arc(pt.x, pt.y, radius + 5, 0, Math.PI * 2);
          ctx.fillStyle = "rgba(249, 197, 61, 0.45)";
          ctx.fill();
        }

        ctx.beginPath();
        ctx.arc(pt.x, pt.y, radius, 0, Math.PI * 2);
        ctx.fillStyle = pin.verified ? "#F7931A" : "#1E1512";
        ctx.fill();
        ctx.lineWidth = 2.5;
        ctx.strokeStyle = pin.verified ? "#1E1512" : "#F7F1E8";
        ctx.stroke();

        ctx.beginPath();
        ctx.arc(pt.x, pt.y, pin.verified ? 3.2 : 2.5, 0, Math.PI * 2);
        ctx.fillStyle = pin.verified ? "#FFFDF7" : "#F9C53D";
        ctx.fill();
      }

      // Draw community center crosshair
      ctx.save();
      ctx.strokeStyle = "#1E1512";
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.moveTo(centerPt.x - 14, centerPt.y);
      ctx.lineTo(centerPt.x - 5, centerPt.y);
      ctx.moveTo(centerPt.x + 5, centerPt.y);
      ctx.lineTo(centerPt.x + 14, centerPt.y);
      ctx.moveTo(centerPt.x, centerPt.y - 14);
      ctx.lineTo(centerPt.x, centerPt.y - 5);
      ctx.moveTo(centerPt.x, centerPt.y + 5);
      ctx.lineTo(centerPt.x, centerPt.y + 14);
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(centerPt.x, centerPt.y, 6, 0, Math.PI * 2);
      ctx.fillStyle = "#F9C53D";
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = "#1E1512";
      ctx.stroke();
      ctx.restore();

      // Draw picked storefront pin if in storefront picker mode
      if (state.pickedPin && Number.isFinite(state.pickedPin.lat) && Number.isFinite(state.pickedPin.lon)) {
        const sp = latLonToScreen(state.pickedPin.lat, state.pickedPin.lon);
        ctx.save();
        ctx.beginPath();
        ctx.arc(sp.x, sp.y, 13, 0, Math.PI * 2);
        ctx.fillStyle = "rgba(29, 122, 78, 0.25)";
        ctx.fill();
        ctx.beginPath();
        ctx.arc(sp.x, sp.y, 8, 0, Math.PI * 2);
        ctx.fillStyle = "#1D7A4E";
        ctx.fill();
        ctx.lineWidth = 2.5;
        ctx.strokeStyle = "#FFFFFF";
        ctx.stroke();
        ctx.restore();
      }

      // Helpful notice overlay if tile proxy is turned off
      if (!state.tileProxyEnabled && missingTileCount > 0) {
        ctx.save();
        const msg = "Map Tile Proxy disabled \u2014 enable & save to load OpenStreetMap tiles";
        ctx.font = "600 12px system-ui, sans-serif";
        const tw = ctx.measureText(msg).width;
        const bw = tw + 24;
        const bx = Math.max(12, (cssWidth - bw) / 2);
        const by = 14;
        ctx.fillStyle = "rgba(30, 21, 18, 0.85)";
        ctx.beginPath();
        if (typeof ctx.roundRect === "function") {
          ctx.roundRect(bx, by, bw, 30, 15);
        } else {
          ctx.rect(bx, by, bw, 30);
        }
        ctx.fill();
        ctx.fillStyle = "#F7F1E8";
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(msg, bx + bw / 2, by + 15);
        ctx.restore();
      }

      ctx.restore();

      // Update zoom badge & button bounds
      const preset = getRadiusPreset(state.radiusMeters);
      zoomBadge.textContent = "z" + String(z) + " \u00B7 " + preset.label + " (min z" + String(state.minZoom) + ")";
      zoomInBtn.disabled = z >= state.maxZoom;
      zoomOutBtn.disabled = z <= state.minZoom;
    }

    function hitTestPin(sx, sy) {
      for (let i = screenPins.length - 1; i >= 0; i -= 1) {
        const sp = screenPins[i];
        const dx = sx - sp.x;
        const dy = sy - sp.y;
        if (dx * dx + dy * dy <= sp.radius * sp.radius) {
          return sp.pin;
        }
      }
      return null;
    }

    function setZoom(nextZoom) {
      const clamped = Math.max(state.minZoom, Math.min(state.maxZoom, Math.round(nextZoom)));
      if (clamped !== state.zoom) {
        state.zoom = clamped;
        scheduleRender();
      }
    }

    function updateHoverUi(pin) {
      state.hoveredPin = pin;
      if (pin) {
        canvas.classList.add("is-hover-pin");
        const tierLabel = pin.verified ? "Verified on Kijiji" : "OpenStreetMap \u00B7 No Account";
        hoverTip.textContent = pin.name + " \u2014 " + tierLabel;
        hoverTip.classList.remove("is-hidden");
      } else {
        canvas.classList.remove("is-hover-pin");
        hoverTip.textContent = "";
        hoverTip.classList.add("is-hidden");
      }
      scheduleRender();
    }

    // Pointer interaction (drag to pan, click to select pin or pick location)
    let pointerDown = false;
    let pointerId = null;
    let downX = 0;
    let downY = 0;
    let startViewPx = null;
    let movedDist = 0;

    function getLocalXY(evt) {
      const rect = canvas.getBoundingClientRect();
      return {
        x: evt.clientX - rect.left,
        y: evt.clientY - rect.top,
      };
    }

    function onPointerDown(evt) {
      if (evt.button !== 0 && evt.pointerType === "mouse") return;
      const pt = getLocalXY(evt);
      pointerDown = true;
      pointerId = evt.pointerId;
      downX = pt.x;
      downY = pt.y;
      movedDist = 0;
      startViewPx = latLonToWorldPx(state.viewLat, state.viewLon, state.zoom);
      if (typeof canvas.setPointerCapture === "function") {
        canvas.setPointerCapture(evt.pointerId);
      }
      canvas.classList.add("is-dragging");
    }

    function onPointerMove(evt) {
      const pt = getLocalXY(evt);
      if (!pointerDown) {
        const hit = hitTestPin(pt.x, pt.y);
        if ((hit && !state.hoveredPin) || (!hit && state.hoveredPin) || (hit && state.hoveredPin && hit.id !== state.hoveredPin.id)) {
          updateHoverUi(hit);
        }
        return;
      }
      if (evt.pointerId !== pointerId || !startViewPx) return;
      const dx = pt.x - downX;
      const dy = pt.y - downY;
      movedDist = Math.max(movedDist, Math.hypot(dx, dy));
      const nextLatLon = worldPxToLatLon(startViewPx.x - dx, startViewPx.y - dy, state.zoom);
      state.viewLat = nextLatLon.lat;
      state.viewLon = nextLatLon.lon;
      scheduleRender();
    }

    function onPointerUp(evt) {
      if (!pointerDown || evt.pointerId !== pointerId) return;
      const pt = getLocalXY(evt);
      pointerDown = false;
      pointerId = null;
      startViewPx = null;
      canvas.classList.remove("is-dragging");

      if (movedDist < 6) {
        const hit = hitTestPin(pt.x, pt.y);
        if (hit && onSelectPin) {
          state.selectedPinId = hit.id;
          onSelectPin(hit);
          scheduleRender();
          return;
        }
        if (state.allowPick && onPickLocation) {
          const picked = screenToLatLon(pt.x, pt.y);
          if (state.pickMode === "storefront") {
            state.pickedPin = { lat: picked.lat, lon: picked.lon };
          } else {
            state.centerLat = picked.lat;
            state.centerLon = picked.lon;
          }
          onPickLocation(picked.lat, picked.lon);
          scheduleRender();
        }
      }
    }

    function onPointerLeave() {
      if (!pointerDown && state.hoveredPin) {
        updateHoverUi(null);
      }
    }

    function onWheel(evt) {
      evt.preventDefault();
      if (evt.deltaY < 0) {
        setZoom(state.zoom + 1);
      } else if (evt.deltaY > 0) {
        setZoom(state.zoom - 1);
      }
    }

    canvas.addEventListener("pointerdown", onPointerDown);
    canvas.addEventListener("pointermove", onPointerMove);
    canvas.addEventListener("pointerup", onPointerUp);
    canvas.addEventListener("pointercancel", onPointerUp);
    canvas.addEventListener("pointerleave", onPointerLeave);
    canvas.addEventListener("wheel", onWheel, { passive: false });

    zoomInBtn.addEventListener("click", function () {
      setZoom(state.zoom + 1);
    });
    zoomOutBtn.addEventListener("click", function () {
      setZoom(state.zoom - 1);
    });
    centerBtn.addEventListener("click", function () {
      state.viewLat = state.centerLat;
      state.viewLon = state.centerLon;
      state.zoom = Math.max(state.minZoom, Math.min(state.maxZoom, state.defaultZoom));
      scheduleRender();
    });

    function onWindowResize() {
      scheduleRender();
    }
    window.addEventListener("resize", onWindowResize);

    scheduleRender();

    return {
      setState(patch) {
        if (!patch || typeof patch !== "object") return;
        if (typeof patch.centerLat === "number" && Number.isFinite(patch.centerLat)) {
          state.centerLat = clampLat(patch.centerLat);
        }
        if (typeof patch.centerLon === "number" && Number.isFinite(patch.centerLon)) {
          state.centerLon = clampLon(patch.centerLon);
        }
        if (typeof patch.radiusMeters === "number" && Number.isFinite(patch.radiusMeters)) {
          const preset = getRadiusPreset(patch.radiusMeters);
          state.radiusMeters = preset.radiusMeters;
          state.minZoom = typeof patch.minZoom === "number" ? patch.minZoom : preset.minZoom;
          state.defaultZoom = typeof patch.defaultZoom === "number" ? patch.defaultZoom : preset.defaultZoom;
          state.maxZoom = typeof patch.maxZoom === "number" ? patch.maxZoom : preset.maxZoom;
        }
        if (typeof patch.minZoom === "number") state.minZoom = Math.max(MIN_SERVER_ZOOM, Math.min(MAX_SERVER_ZOOM, patch.minZoom));
        if (typeof patch.maxZoom === "number") state.maxZoom = Math.max(state.minZoom, Math.min(MAX_SERVER_ZOOM, patch.maxZoom));
        if (typeof patch.defaultZoom === "number") state.defaultZoom = Math.max(state.minZoom, Math.min(state.maxZoom, patch.defaultZoom));
        if (typeof patch.tileProxyEnabled === "boolean") state.tileProxyEnabled = patch.tileProxyEnabled;
        if (typeof patch.allowPick === "boolean") state.allowPick = patch.allowPick;
        if (Array.isArray(patch.pins)) state.pins = patch.pins;
        if ("pickedPin" in patch) state.pickedPin = patch.pickedPin;
        if ("selectedPinId" in patch) state.selectedPinId = patch.selectedPinId;

        if (patch.recenter) {
          state.viewLat = state.centerLat;
          state.viewLon = state.centerLon;
          state.zoom = typeof patch.zoom === "number" ? patch.zoom : state.defaultZoom;
        } else if (typeof patch.zoom === "number") {
          state.zoom = patch.zoom;
        }
        state.zoom = Math.max(state.minZoom, Math.min(state.maxZoom, Math.round(state.zoom)));
        scheduleRender();
      },
      clearTileCache() {
        tileCache.clear();
        scheduleRender();
      },
      recenter() {
        state.viewLat = state.centerLat;
        state.viewLon = state.centerLon;
        state.zoom = Math.max(state.minZoom, Math.min(state.maxZoom, state.defaultZoom));
        scheduleRender();
      },
      resize() {
        scheduleRender();
      },
      destroy() {
        if (rafId) window.cancelAnimationFrame(rafId);
        window.removeEventListener("resize", onWindowResize);
        tileCache.clear();
      },
    };
  }

  root.KijijiMapPicker = Object.freeze({
    RADIUS_PRESETS,
    getRadiusPreset,
    deriveBoundingBox,
    latLonToWorldPx,
    worldPxToLatLon,
    buildTileUrl,
    createMapPicker,
  });
})(typeof globalThis !== "undefined" ? globalThis : window);
