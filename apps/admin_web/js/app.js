(function (root) {
  "use strict";

  const ALL_ROLES = Object.freeze([
    { id: "owner", label: "Owner", steward: true },
    { id: "board_admin", label: "Board Admin", steward: true },
    { id: "moderator", label: "Moderator", steward: true },
    { id: "educator", label: "Educator", steward: false },
    { id: "verified_merchant", label: "Verified Merchant", steward: false },
    { id: "shop_manager", label: "Shop Manager", steward: false },
    { id: "cashier_pos", label: "Cashier POS", steward: false },
    { id: "program_member", label: "Program Member", steward: false },
    { id: "neighbor", label: "Neighbor", steward: false },
    { id: "probation_member", label: "Probation Member", steward: false },
    { id: "tourist", label: "Tourist", steward: false },
  ]);

  // Strictly the 5 non-steward grantable invite roles (`services/relay-server/src/admission.rs`)
  const INVITE_ROLES = Object.freeze([
    { id: "neighbor", label: "Neighbor" },
    { id: "probation_member", label: "Probation Member" },
    { id: "program_member", label: "Program Member" },
    { id: "verified_merchant", label: "Verified Merchant" },
    { id: "educator", label: "Educator" },
  ]);

  const SHOP_CATEGORIES = Object.freeze([
    { id: "merchant", label: "General Merchant" },
    { id: "grocery", label: "Grocery / Market" },
    { id: "bakery", label: "Bakery" },
    { id: "cafe", label: "Cafe / Coffee" },
    { id: "restaurant", label: "Restaurant / Food" },
    { id: "pharmacy", label: "Pharmacy / Health" },
    { id: "hardware", label: "Hardware / Tools" },
    { id: "clothing", label: "Clothing / Tailoring" },
    { id: "electronics", label: "Electronics / Repair" },
    { id: "services", label: "Local Services" },
    { id: "agriculture", label: "Farm / Produce" },
    { id: "crafts", label: "Artisan / Crafts" },
  ]);

  // Exact 9-role per-course Classroom allowlist (`ADR-0006` §13.2)
  const CLASSROOM_ROLES = Object.freeze([
    {
      id: "tourist",
      label: "Tourist (Visitors Welcome \u2014 e.g. Community Tour)",
      shortLabel: "Tourist \u00B7 Visitors Welcome",
      highlight: true,
    },
    { id: "probation_member", label: "Probation Member", shortLabel: "Probation Member", highlight: false },
    { id: "neighbor", label: "Neighbor", shortLabel: "Neighbor", highlight: false },
    { id: "program_member", label: "Program Member", shortLabel: "Program Member", highlight: false },
    { id: "verified_merchant", label: "Verified Merchant", shortLabel: "Verified Merchant", highlight: false },
    { id: "educator", label: "Educator", shortLabel: "Educator", highlight: false },
    { id: "moderator", label: "Moderator", shortLabel: "Moderator", highlight: false },
    { id: "board_admin", label: "Board Admin", shortLabel: "Board Admin", highlight: false },
    { id: "owner", label: "Owner", shortLabel: "Owner", highlight: false },
  ]);

  const CLASSROOM_ROLE_ID_SET = new Set(CLASSROOM_ROLES.map((r) => r.id));
  const CLASSROOM_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,127}$/;
  const LESSON_REF_RE = /^30023:[0-9a-f]{64}:[a-z0-9][a-z0-9_-]{0,127}$/;
  const HEX64_RE = /^[0-9a-f]{64}$/;
  const ALLOWED_COVER_MIMES = new Set(["image/jpeg", "image/png", "image/webp"]);
  const MAX_COVER_BYTES = 2 * 1024 * 1024;
  const BLOSSOM_COVER_URL_RE =
    /^https:\/\/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)\/blossom\/([0-9a-f]{64})$/;
  const SAFE_IMAGE_DATA_URL_RE = /^data:image\/(?:jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/;
  const LESSON_FORMATS = Object.freeze(["Reading", "Quiz", "Audio + Reading", "Video + Reading"]);

  const ALLOWED_ICONS = new Set([
    "kijiji-k",
    "map",
    "market-stall",
    "people",
    "history",
    "qr-code",
    "key",
    "logout",
    "refresh",
    "sync",
    "location",
    "verified",
    "globe",
    "bolt",
    "bitcoin",
    "copy",
    "link",
    "plus",
    "trash",
    "shield",
    "block",
    "check-circle",
    "alert-circle",
    "edit",
    "person-plus",
    "clock",
    "close",
    "filter",
    "graduation-cap",
    "book",
    "quiz",
    "file",
    "send",
    "phone",
    "certificate",
    "arrow-up",
    "arrow-down",
    "checklist",
    "tourist",
    "eye",
    "warning",
  ]);

  const SAFE_ATTRS = new Set([
    "id",
    "type",
    "name",
    "placeholder",
    "alt",
    "title",
    "role",
    "tabindex",
    "for",
    "min",
    "max",
    "step",
    "maxlength",
    "autocomplete",
    "readonly",
    "required",
    "width",
    "height",
    "colspan",
    "scope",
    "inputmode",
    "rows",
    "accept",
  ]);

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs && typeof attrs === "object") {
      for (const [key, val] of Object.entries(attrs)) {
        if (val === null || val === undefined || val === false) continue;
        if (key === "className") {
          node.className = String(val);
        } else if (key === "text") {
          node.textContent = String(val);
        } else if (key === "value" && "value" in node) {
          node.value = String(val);
        } else if (key === "checked" && "checked" in node) {
          node.checked = Boolean(val);
        } else if (key === "disabled" && "disabled" in node) {
          node.disabled = Boolean(val);
        } else if (key === "selected" && "selected" in node) {
          node.selected = Boolean(val);
        } else if (key.startsWith("aria-") || key.startsWith("data-") || SAFE_ATTRS.has(key)) {
          node.setAttribute(key, val === true ? "" : String(val));
        }
      }
    }
    if (children !== undefined && children !== null) {
      const list = Array.isArray(children) ? children : [children];
      for (let i = 0; i < list.length; i += 1) {
        const child = list[i];
        if (child === null || child === undefined || child === false) continue;
        if (typeof child === "string" || typeof child === "number") {
          node.appendChild(document.createTextNode(String(child)));
        } else {
          node.appendChild(child);
        }
      }
    }
    return node;
  }

  function iconEl(name, extraClass) {
    const safeName = ALLOWED_ICONS.has(name) ? name : "alert-circle";
    const img = document.createElement("img");
    img.src = "icons/" + safeName + ".svg";
    img.alt = "";
    img.className = extraClass ? "icon " + extraClass : "icon";
    img.setAttribute("aria-hidden", "true");
    return img;
  }

  function normalizeRoleId(raw) {
    const s = String(raw || "")
      .trim()
      .replace(/([a-z])([A-Z])/g, "$1_$2")
      .toLowerCase()
      .replace(/[\s-]+/g, "_");
    return s;
  }

  function roleLabel(roleId) {
    const norm = normalizeRoleId(roleId);
    for (let i = 0; i < ALL_ROLES.length; i += 1) {
      if (ALL_ROLES[i].id === norm) return ALL_ROLES[i].label;
    }
    return norm.replace(/_/g, " ");
  }

  function isStewardRole(roleId) {
    const norm = normalizeRoleId(roleId);
    return norm === "owner" || norm === "board_admin" || norm === "moderator";
  }

  function roleBadgeClass(roleId) {
    const norm = normalizeRoleId(roleId);
    if (norm === "owner") return "pill pill-gold";
    if (norm === "board_admin") return "pill pill-bitcoin";
    if (norm === "moderator" || norm === "educator") return "pill pill-positive";
    if (norm === "verified_merchant") return "pill pill-bitcoin";
    return "pill pill-neutral";
  }

  function shortHex(hex, head, tail) {
    const s = String(hex || "").trim();
    const h = head || 8;
    const t = tail || 6;
    if (s.length <= h + t + 3) return s;
    return s.slice(0, h) + "\u2026" + s.slice(-t);
  }

  function formatShortCode(code) {
    const clean = String(code || "")
      .trim()
      .replace(/\s+/g, "");
    if (clean.length === 8) {
      return clean.slice(0, 4) + " " + clean.slice(4);
    }
    return clean;
  }

  function formatUnixTime(unixSec) {
    const n = Number(unixSec);
    if (!Number.isFinite(n) || n <= 0) return "Never";
    const d = new Date(n * 1000);
    if (Number.isNaN(d.getTime())) return "Never";
    return d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  const DEFAULT_MAP_CENTER_LAT = -1.1475;
  const DEFAULT_MAP_CENTER_LON = 36.935;

  function normalizeMapConfig(raw) {
    const cfg = raw && typeof raw === "object" ? raw : {};
    const bbox = cfg.bbox && typeof cfg.bbox === "object" ? cfg.bbox : null;

    let centerLat = DEFAULT_MAP_CENTER_LAT;
    if (typeof cfg.center_lat_e5 === "number" && Number.isFinite(cfg.center_lat_e5)) {
      centerLat = cfg.center_lat_e5 / 100000;
    } else if (typeof cfg.center_lat === "number" && Number.isFinite(cfg.center_lat)) {
      centerLat = cfg.center_lat;
    } else if (bbox && typeof bbox.center_lat === "number" && Number.isFinite(bbox.center_lat)) {
      centerLat = bbox.center_lat;
    }

    let centerLon = DEFAULT_MAP_CENTER_LON;
    if (typeof cfg.center_lon_e5 === "number" && Number.isFinite(cfg.center_lon_e5)) {
      centerLon = cfg.center_lon_e5 / 100000;
    } else if (typeof cfg.center_lon === "number" && Number.isFinite(cfg.center_lon)) {
      centerLon = cfg.center_lon;
    } else if (bbox && typeof bbox.center_lon === "number" && Number.isFinite(bbox.center_lon)) {
      centerLon = bbox.center_lon;
    }

    const rawRadius = Number(cfg.radius_meters);
    const radiusMeters = Number.isFinite(rawRadius) && rawRadius > 0 ? rawRadius : 5000;

    return {
      configured_in_db: Boolean(cfg.configured_in_db),
      center_lat: centerLat,
      center_lon: centerLon,
      center_lat_e5: Math.round(centerLat * 100000),
      center_lon_e5: Math.round(centerLon * 100000),
      radius_meters: radiusMeters,
      min_zoom: typeof cfg.min_zoom === "number" ? cfg.min_zoom : null,
      default_zoom: typeof cfg.default_zoom === "number" ? cfg.default_zoom : null,
      max_zoom: typeof cfg.max_zoom === "number" ? cfg.max_zoom : null,
      bbox,
      tile_proxy_enabled: Boolean(cfg.tile_proxy_enabled),
      osm_sync_enabled: Boolean(cfg.osm_sync_enabled),
      last_osm_sync_unix: typeof cfg.last_osm_sync_unix === "number" ? cfg.last_osm_sync_unix : null,
      updated_at_unix: typeof cfg.updated_at_unix === "number" ? cfg.updated_at_unix : null,
      updated_by_pubkey: cfg.updated_by_pubkey ? String(cfg.updated_by_pubkey) : null,
    };
  }

  function normalizeVerifiedMerchant(item) {
    const src = item && typeof item === "object" ? item : {};
    const pubkey = String(src.shop_pubkey || src.merchant_pubkey || src.pubkey || "").toLowerCase();
    const rawLat =
      typeof src.lat === "number" && Number.isFinite(src.lat)
        ? src.lat
        : typeof src.public_shop_lat_e5 === "number" && Number.isFinite(src.public_shop_lat_e5)
          ? src.public_shop_lat_e5 / 100000
          : null;
    const rawLon =
      typeof src.lon === "number" && Number.isFinite(src.lon)
        ? src.lon
        : typeof src.public_shop_lon_e5 === "number" && Number.isFinite(src.public_shop_lon_e5)
          ? src.public_shop_lon_e5 / 100000
          : null;

    const explicitFlag = typeof src.has_storefront === "boolean" ? src.has_storefront : rawLat !== null && rawLon !== null;
    const hasStorefront = Boolean(explicitFlag && rawLat !== null && rawLon !== null);

    const rawName = String(src.shop_name || src.name || "").trim();
    return {
      id: "verified:" + (pubkey || String(src.id || "")),
      shop_pubkey: pubkey,
      has_storefront: hasStorefront,
      shop_name: rawName || "Verified Merchant (" + shortHex(pubkey, 6, 4) + ")",
      raw_shop_name: rawName,
      shop_category: String(src.shop_category || src.category || "merchant"),
      landmark_label: String(src.landmark_label || src.public_landmark_label || ""),
      lat: hasStorefront ? rawLat : null,
      lon: hasStorefront ? rawLon : null,
      publish_public_pin: Boolean(src.publish_public_pin),
      osm_node_id: src.osm_node_id !== null && src.osm_node_id !== undefined ? Number(src.osm_node_id) : null,
      updated_at_unix: Number(src.updated_at_unix || 0),
    };
  }

  function normalizeOsmMerchant(item) {
    const src = item && typeof item === "object" ? item : {};
    const osmNodeId =
      src.osm_node_id !== null && src.osm_node_id !== undefined ? Number(src.osm_node_id) : null;
    const lat =
      typeof src.lat === "number" && Number.isFinite(src.lat)
        ? src.lat
        : typeof src.lat_e5 === "number" && Number.isFinite(src.lat_e5)
          ? src.lat_e5 / 100000
          : null;
    const lon =
      typeof src.lon === "number" && Number.isFinite(src.lon)
        ? src.lon
        : typeof src.lon_e5 === "number" && Number.isFinite(src.lon_e5)
          ? src.lon_e5 / 100000
          : null;
    const linked =
      typeof src.linked_to_merchant_pubkey === "string" && src.linked_to_merchant_pubkey.trim()
        ? src.linked_to_merchant_pubkey.trim().toLowerCase()
        : null;
    return {
      id: "osm:" + String(src.id || osmNodeId || src.name || Math.random()),
      osm_node_id: osmNodeId,
      name: String(src.name || src.display_name || "OpenStreetMap Merchant"),
      category: String(src.category || src.shop_category || "merchant"),
      neighborhood: String(src.neighborhood || src.landmark_label || ""),
      opening_hours: String(src.opening_hours || ""),
      accepts_lightning: Boolean(src.accepts_lightning),
      accepts_onchain: Boolean(src.accepts_onchain),
      lat,
      lon,
      linked_to_merchant_pubkey: linked,
    };
  }

  function normalizeMerchantsResponse(res) {
    const payload = res && typeof res === "object" ? res : {};
    const rawVerified = Array.isArray(payload.verified_merchants) ? payload.verified_merchants : [];
    const rawOsm = Array.isArray(payload.external_osm_merchants)
      ? payload.external_osm_merchants
      : Array.isArray(payload.osm_external_merchants)
        ? payload.osm_external_merchants
        : [];
    return {
      verified_merchants: rawVerified.map(normalizeVerifiedMerchant),
      external_osm_merchants: rawOsm.map(normalizeOsmMerchant),
    };
  }

  function normalizeMember(m) {
    const src = m && typeof m === "object" ? m : {};
    const pubkey = String(src.pubkey_hex64 || src.pubkey || "").toLowerCase();
    return {
      ...src,
      pubkey,
      pubkey_hex64: pubkey,
      roles: Array.isArray(src.roles) ? src.roles.map(normalizeRoleId) : [],
      is_banned: Boolean(src.is_banned),
      admitted_at_unix: Number(src.admitted_at_unix || 0),
      updated_at_unix: Number(src.updated_at_unix || 0),
      primary_handle: src.primary_handle ? String(src.primary_handle) : null,
      has_storefront: Boolean(src.has_storefront),
    };
  }

  function normalizeInvite(inv) {
    const src = inv && typeof inv === "object" ? inv : {};
    return {
      ...src,
      code_sha256: String(src.code_sha256 || ""),
      role: String(src.role || src.target_role || ""),
      used_count: Number(src.used_count ?? src.uses_count ?? src.uses ?? 0),
      max_uses: Number(src.max_uses || 1),
      expires_at_unix: Number(src.expires_at_unix || 0),
      revoked: Boolean(src.revoked || src.revoked_at_unix || src.is_revoked),
    };
  }

  function extractOsmSyncCounts(res) {
    const src = res && typeof res === "object" ? res : {};
    return {
      syncedCount: Number(src.synced_count) || 0,
      droppedCount: Number(src.dropped_count ?? src.filtered_out_count ?? 0) || 0,
    };
  }

  function buildMapPins(verifiedMerchants, osmExternalMerchants) {
    const pins = [];
    for (let i = 0; i < verifiedMerchants.length; i += 1) {
      const m = verifiedMerchants[i];
      if (!m.has_storefront || !Number.isFinite(m.lat) || !Number.isFinite(m.lon)) continue;
      pins.push({
        id: m.id,
        name: m.shop_name,
        category: m.shop_category,
        subtitle: m.landmark_label,
        lat: m.lat,
        lon: m.lon,
        verified: true,
        shop_pubkey: m.shop_pubkey,
        osm_node_id: m.osm_node_id,
      });
    }
    for (let i = 0; i < osmExternalMerchants.length; i += 1) {
      const m = osmExternalMerchants[i];
      if (m.linked_to_merchant_pubkey || !Number.isFinite(m.lat) || !Number.isFinite(m.lon)) continue;
      pins.push({
        id: m.id,
        name: m.name,
        category: m.category,
        subtitle: m.neighborhood,
        lat: m.lat,
        lon: m.lon,
        verified: false,
        osm_node_id: m.osm_node_id,
        accepts_lightning: m.accepts_lightning,
        accepts_onchain: m.accepts_onchain,
        opening_hours: m.opening_hours,
      });
    }
    return pins;
  }

  // ==================== SLICE 2 PURE NORMALIZERS, VALIDATORS & TAG BUILDERS ====================

  function normalizeMerchantClaim(item) {
    const src = item && typeof item === "object" ? item : {};
    const latE5 =
      typeof src.requested_lat_e5 === "number" && Number.isFinite(src.requested_lat_e5)
        ? Math.round(src.requested_lat_e5)
        : null;
    const lonE5 =
      typeof src.requested_lon_e5 === "number" && Number.isFinite(src.requested_lon_e5)
        ? Math.round(src.requested_lon_e5)
        : null;
    return {
      claim_id: String(src.claim_id || ""),
      claimant_pubkey: String(src.claimant_pubkey || "").toLowerCase(),
      osm_node_id:
        src.osm_node_id !== null && src.osm_node_id !== undefined && Number.isFinite(Number(src.osm_node_id))
          ? Number(src.osm_node_id)
          : null,
      requested_shop_name: String(src.requested_shop_name || ""),
      requested_category: String(src.requested_category || "merchant"),
      requested_landmark: String(src.requested_landmark || ""),
      requested_lat_e5: latE5,
      requested_lon_e5: lonE5,
      lat: latE5 !== null ? latE5 / 100000 : null,
      lon: lonE5 !== null ? lonE5 / 100000 : null,
      steward_note: String(src.steward_note || ""),
      status: String(src.status || "pending").toLowerCase(),
      reviewed_by_pubkey: src.reviewed_by_pubkey ? String(src.reviewed_by_pubkey).toLowerCase() : null,
      review_reason: String(src.review_reason || ""),
      created_at_unix: Number(src.created_at_unix || 0),
      updated_at_unix: Number(src.updated_at_unix || 0),
    };
  }

  function parseBlossomCoverUrl(rawUrl) {
    if (typeof rawUrl !== "string") return null;
    const trimmed = rawUrl.trim();
    const match = BLOSSOM_COVER_URL_RE.exec(trimmed);
    if (!match) return null;
    return {
      url: trimmed,
      host: match[1],
      sha256: match[2],
    };
  }

  function isValidBlossomCoverUrl(rawUrl) {
    return parseBlossomCoverUrl(rawUrl) !== null;
  }

  function extractBlossomCoverSha256(rawUrl) {
    const parsed = parseBlossomCoverUrl(rawUrl);
    return parsed ? parsed.sha256 : null;
  }

  function isSafeImageDataUrl(value) {
    return typeof value === "string" && SAFE_IMAGE_DATA_URL_RE.test(value);
  }

  function readCoverFileAsSafeDataUrl(file) {
    if (root.KijijiApi && typeof root.KijijiApi.readImageFileAsDataUrl === "function") {
      return root.KijijiApi.readImageFileAsDataUrl(file);
    }
    if (!file || typeof file !== "object") {
      return Promise.reject(new Error("Select a JPEG, PNG, or WebP cover image."));
    }
    const mime = typeof file.type === "string" ? file.type.split(";")[0].trim().toLowerCase() : "";
    if (!ALLOWED_COVER_MIMES.has(mime)) {
      return Promise.reject(new Error("Cover image must be JPEG, PNG, or WebP."));
    }
    if (typeof root.FileReader !== "function") {
      return Promise.reject(new Error("FileReader is unavailable in this browser."));
    }
    return new Promise((resolve, reject) => {
      const reader = new root.FileReader();
      reader.onload = function () {
        const result = typeof reader.result === "string" ? reader.result : "";
        if (!isSafeImageDataUrl(result)) {
          reject(new Error("Cover preview failed strict JPEG/PNG/WebP data URL check."));
          return;
        }
        resolve(result);
      };
      reader.onerror = function () {
        reject(new Error("Could not read cover image preview."));
      };
      reader.readAsDataURL(file);
    });
  }

  function normalizeClassroomCourse(item) {
    const src = item && typeof item === "object" ? item : {};
    const rolesRaw = Array.isArray(src.allowed_roles) ? src.allowed_roles : [];
    const allowedRoles = [];
    for (let i = 0; i < rolesRaw.length; i += 1) {
      const r = normalizeRoleId(rolesRaw[i]);
      if (CLASSROOM_ROLE_ID_SET.has(r) && !allowedRoles.includes(r)) {
        allowedRoles.push(r);
      }
    }
    const lessonRefs = Array.isArray(src.lesson_refs)
      ? src.lesson_refs.map((x) => String(x || "").trim()).filter(Boolean)
      : [];
    const parsedCover = parseBlossomCoverUrl(src.cover_image_url);
    return {
      d_slug: String(src.d_slug || ""),
      title: String(src.title || src.d_slug || "Untitled Course"),
      description: String(src.description || ""),
      cover_image_url: parsedCover ? parsedCover.url : null,
      allowed_roles: allowedRoles,
      lesson_refs: lessonRefs,
      author_pubkey: String(src.author_pubkey || "").toLowerCase(),
      created_at: Number(src.created_at || 0),
      event_id: String(src.event_id || "").toLowerCase(),
    };
  }

  function normalizeClassroomLesson(item) {
    const src = item && typeof item === "object" ? item : {};
    const quizJson = typeof src.quiz_json === "string" && src.quiz_json.trim() !== "" ? src.quiz_json : null;
    return {
      d_slug: String(src.d_slug || ""),
      title: String(src.title || src.d_slug || "Untitled Lesson"),
      summary: String(src.summary || ""),
      course_slug: String(src.course_slug || ""),
      duration: String(src.duration || ""),
      format: String(src.format || "Reading"),
      content: String(src.content || ""),
      has_quiz: Boolean(src.has_quiz || quizJson),
      quiz_json: quizJson,
      author_pubkey: String(src.author_pubkey || "").toLowerCase(),
      created_at: Number(src.created_at || 0),
      event_id: String(src.event_id || "").toLowerCase(),
    };
  }

  function normalizeSignRequest(item) {
    const src = item && typeof item === "object" ? item : {};
    return {
      req_id: String(src.req_id || ""),
      kind: Number(src.kind || 30023),
      summary_label: String(src.summary_label || ""),
      d_slug: String(src.d_slug || ""),
      tags: Array.isArray(src.tags) ? src.tags : [],
      content: String(src.content || ""),
      created_at_unix: Number(src.created_at_unix || 0),
      expires_at_unix: Number(src.expires_at_unix || 0),
    };
  }

  function normalizeClassroomResponse(res) {
    const payload = res && typeof res === "object" ? res : {};
    return {
      courses: (Array.isArray(payload.courses) ? payload.courses : []).map(normalizeClassroomCourse),
      lessons: (Array.isArray(payload.lessons) ? payload.lessons : []).map(normalizeClassroomLesson),
      pending_sign_requests: (
        Array.isArray(payload.pending_sign_requests) ? payload.pending_sign_requests : []
      ).map(normalizeSignRequest),
    };
  }

  function slugifyClassroomId(raw) {
    const clean = String(raw || "")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "-")
      .replace(/-+/g, "-")
      .replace(/^[^a-z0-9]+/, "")
      .replace(/[-_]+$/, "")
      .slice(0, 128);
    return clean;
  }

  function isValidClassroomSlug(slug) {
    return typeof slug === "string" && CLASSROOM_SLUG_RE.test(slug);
  }

  function detectRawHtmlOrScript(text) {
    const raw = String(text || "");
    if (!raw) return { ok: true, reason: null };
    const lower = raw.toLowerCase();

    if (/<\/?[a-z!][^>]*>/i.test(raw) || /<(?:script|svg|iframe|object|embed|img|video|audio|style|form|meta|link|base|math|html|body|a[\s/])/i.test(raw)) {
      return {
        ok: false,
        reason: "Raw HTML tags (<...>) are not allowed in Classroom content. Use plain Markdown (#, ##, -, paragraphs).",
      };
    }

    const forbiddenSchemes = ["java" + "script:", "vb" + "script:"];
    for (let i = 0; i < forbiddenSchemes.length; i += 1) {
      if (lower.includes(forbiddenSchemes[i])) {
        return {
          ok: false,
          reason: "Script URI schemes are forbidden in Classroom content.",
        };
      }
    }

    const dangerousDataPrefixes = ["text/", "image/", "application/", "audio/", "video/", ",", ";", "base64"];
    let searchIdx = lower.indexOf("data:");
    while (searchIdx !== -1) {
      const after = lower.slice(searchIdx + 5).replace(/^[ \t\n\r]+/, "");
      for (let i = 0; i < dangerousDataPrefixes.length; i += 1) {
        if (after.startsWith(dangerousDataPrefixes[i])) {
          return {
            ok: false,
            reason: "Embedded data: URIs are forbidden in Classroom content.",
          };
        }
      }
      searchIdx = lower.indexOf("data:", searchIdx + 5);
    }

    if (/(?:^|[^a-z0-9])on[a-z]+\s*=/i.test(lower)) {
      return {
        ok: false,
        reason: "Inline event handler patterns (on*=) are forbidden in Classroom content.",
      };
    }

    return { ok: true, reason: null };
  }

  function parseSafeMarkdownBlocks(markdownText) {
    const lines = String(markdownText || "").replace(/\r\n/g, "\n").split("\n");
    const blocks = [];
    let currentList = null;
    let currentParagraph = [];

    function flushParagraph() {
      if (currentParagraph.length > 0) {
        blocks.push({ type: "p", text: currentParagraph.join("\n") });
        currentParagraph = [];
      }
    }
    function flushList() {
      if (currentList && currentList.length > 0) {
        blocks.push({ type: "ul", items: currentList });
        currentList = null;
      }
    }

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      const trimmed = line.trim();
      if (trimmed === "") {
        flushParagraph();
        flushList();
        continue;
      }
      if (trimmed.startsWith("### ")) {
        flushParagraph();
        flushList();
        blocks.push({ type: "h3", text: trimmed.slice(4).trim() });
      } else if (trimmed.startsWith("## ")) {
        flushParagraph();
        flushList();
        blocks.push({ type: "h2", text: trimmed.slice(3).trim() });
      } else if (trimmed.startsWith("# ")) {
        flushParagraph();
        flushList();
        blocks.push({ type: "h1", text: trimmed.slice(2).trim() });
      } else if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
        flushParagraph();
        if (!currentList) currentList = [];
        currentList.push(trimmed.slice(2).trim());
      } else {
        flushList();
        currentParagraph.push(line);
      }
    }
    flushParagraph();
    flushList();
    return blocks;
  }

  function renderSafeMarkdownPreview(container, markdownText) {
    if (!container) return;
    const blocks = parseSafeMarkdownBlocks(markdownText);
    if (blocks.length === 0) {
      const empty = document.createElement("p");
      empty.className = "md-preview-empty";
      empty.textContent = "Live safe preview appears here as you write Markdown (# headings, - bullet lists, paragraphs).";
      container.replaceChildren(empty);
      return;
    }
    const nodes = [];
    for (let i = 0; i < blocks.length; i += 1) {
      const b = blocks[i];
      if (b.type === "h1") {
        const h = document.createElement("h2");
        h.textContent = b.text;
        nodes.push(h);
      } else if (b.type === "h2") {
        const h = document.createElement("h3");
        h.textContent = b.text;
        nodes.push(h);
      } else if (b.type === "h3") {
        const h = document.createElement("h4");
        h.textContent = b.text;
        nodes.push(h);
      } else if (b.type === "ul") {
        const ul = document.createElement("ul");
        for (let j = 0; j < b.items.length; j += 1) {
          const li = document.createElement("li");
          li.textContent = b.items[j];
          ul.appendChild(li);
        }
        nodes.push(ul);
      } else {
        const p = document.createElement("p");
        p.textContent = b.text;
        nodes.push(p);
      }
    }
    container.replaceChildren(...nodes);
  }

  function buildQuizSchemaV1(input) {
    const src = input && typeof input === "object" ? input : {};
    const quizId = slugifyClassroomId(src.quizId || src.quiz_id || "lesson-quiz") || "lesson-quiz";
    const pct = Math.trunc(Number(src.passThresholdPct ?? src.pass_threshold_pct ?? 80));
    if (!Number.isFinite(pct) || pct < 1 || pct > 100) {
      throw new Error("Quiz pass threshold must be an integer between 1 and 100.");
    }
    const rawQuestions = Array.isArray(src.questions) ? src.questions : [];
    if (rawQuestions.length === 0) {
      throw new Error("Add at least one quiz question or turn off Attach Quiz.");
    }
    const questions = [];
    for (let i = 0; i < rawQuestions.length; i += 1) {
      const q = rawQuestions[i] || {};
      const qId = String(q.id || "q" + String(i + 1)).trim() || "q" + String(i + 1);
      const prompt = String(q.prompt_plain_text ?? q.prompt ?? "").trim();
      if (!prompt) {
        throw new Error("Question #" + String(i + 1) + " prompt is required.");
      }
      const promptHtmlCheck = detectRawHtmlOrScript(prompt);
      if (!promptHtmlCheck.ok) {
        throw new Error("Question #" + String(i + 1) + ": " + promptHtmlCheck.reason);
      }
      const rawChoices = Array.isArray(q.choices) ? q.choices : [];
      if (rawChoices.length < 2 || rawChoices.length > 4) {
        throw new Error("Question #" + String(i + 1) + " must have between 2 and 4 answer choices.");
      }
      const choices = [];
      const choiceIds = new Set();
      for (let cIdx = 0; cIdx < rawChoices.length; cIdx += 1) {
        const c = rawChoices[cIdx] || {};
        const cId = String(c.id || String.fromCharCode(97 + cIdx)).trim() || String.fromCharCode(97 + cIdx);
        const cText = String(c.text_plain_text ?? c.text ?? "").trim();
        if (!cText) {
          throw new Error("Question #" + String(i + 1) + ", choice " + cId.toUpperCase() + " cannot be empty.");
        }
        const cHtml = detectRawHtmlOrScript(cText);
        if (!cHtml.ok) {
          throw new Error("Question #" + String(i + 1) + " choice: " + cHtml.reason);
        }
        if (choiceIds.has(cId)) {
          throw new Error("Question #" + String(i + 1) + " has duplicate choice ID " + cId);
        }
        choiceIds.add(cId);
        choices.push({ id: cId, text_plain_text: cText });
      }
      const correctChoiceId = String(q.correct_choice_id || "").trim();
      if (!choiceIds.has(correctChoiceId)) {
        throw new Error("Question #" + String(i + 1) + " must select a valid correct answer choice.");
      }
      const builtQ = {
        id: qId,
        prompt_plain_text: prompt,
        choices,
        correct_choice_id: correctChoiceId,
      };
      const explanation = String(q.explanation_plain_text ?? q.explanation ?? "").trim();
      if (explanation) {
        const expHtml = detectRawHtmlOrScript(explanation);
        if (!expHtml.ok) {
          throw new Error("Question #" + String(i + 1) + " explanation: " + expHtml.reason);
        }
        builtQ.explanation_plain_text = explanation;
      }
      questions.push(builtQ);
    }

    return {
      schema_version: "1",
      quiz_id: quizId,
      pass_threshold_pct: pct,
      questions,
    };
  }

  function sanitizeSummaryLabel(prefix, rawTitle, fallbackSlug) {
    const cleanBody = String(rawTitle || "")
      .replace(/[<>]/g, "")
      .replace(/\s+/g, " ")
      .trim();
    const label = (prefix + (cleanBody || String(fallbackSlug || ""))).trim().slice(0, 96).trim();
    return label || prefix.replace(/:\s*$/, "");
  }

  function buildCourseEventDraft(input) {
    const src = input && typeof input === "object" ? input : {};
    const slug = String(src.slug || "").trim().toLowerCase();
    if (!isValidClassroomSlug(slug)) {
      throw new Error("Course slug must start with a-z or 0-9 and use only lowercase letters, numbers, '-' or '_' (1-128 chars).");
    }
    const title = String(src.title || "").trim();
    if (!title || title.length > 128) {
      throw new Error("Course title is required (1 to 128 characters).");
    }
    const description = String(src.description || "").trim();
    for (const [label, val] of [
      ["Course title", title],
      ["Course description", description],
    ]) {
      const check = detectRawHtmlOrScript(val);
      if (!check.ok) {
        throw new Error(label + ": " + check.reason);
      }
    }

    const rawRoles = Array.isArray(src.allowedRoles)
      ? src.allowedRoles
      : src.allowedRoles &&
          typeof src.allowedRoles !== "string" &&
          typeof src.allowedRoles[Symbol.iterator] === "function"
        ? Array.from(src.allowedRoles)
        : [];
    const allowedRoles = [];
    for (let i = 0; i < rawRoles.length; i += 1) {
      const r = normalizeRoleId(rawRoles[i]);
      if (CLASSROOM_ROLE_ID_SET.has(r) && !allowedRoles.includes(r)) {
        allowedRoles.push(r);
      }
    }
    if (allowedRoles.length === 0) {
      throw new Error("Select at least one allowed role for this course.");
    }

    const rawCover = src.cover_image_url !== undefined ? src.cover_image_url : src.coverImageUrl;
    let coverUrl = null;
    if (rawCover !== null && rawCover !== undefined && String(rawCover).trim() !== "") {
      if (typeof rawCover !== "string") {
        throw new Error("Course cover image URL must be a valid community Blossom HTTPS URL (/blossom/<64-hex>).");
      }
      const parsedCover = parseBlossomCoverUrl(rawCover);
      if (!parsedCover) {
        throw new Error("Course cover image URL must be a valid community Blossom HTTPS URL (/blossom/<64-hex>).");
      }
      coverUrl = parsedCover.url;
    }

    const tags = [
      ["-"],
      ["d", slug],
      ["title", title],
      ["description", description],
    ];
    if (coverUrl) {
      tags.push(["image", coverUrl]);
    }
    for (let i = 0; i < allowedRoles.length; i += 1) {
      tags.push(["role", allowedRoles[i]]);
    }
    const educatorPk = String(src.educatorPubkey || "").trim().toLowerCase();
    if (HEX64_RE.test(educatorPk)) {
      tags.push(["educator", educatorPk]);
    }

    const rawRefs = Array.isArray(src.lessonRefs) ? src.lessonRefs : [];
    const seenRefs = new Set();
    for (let i = 0; i < rawRefs.length; i += 1) {
      const ref = String(rawRefs[i] || "").trim().toLowerCase();
      if (!LESSON_REF_RE.test(ref)) {
        throw new Error("Invalid lesson reference: " + ref);
      }
      if (!seenRefs.has(ref)) {
        seenRefs.add(ref);
        tags.push(["a", ref]);
      }
    }

    const createdAt =
      typeof src.createdAt === "number" && Number.isFinite(src.createdAt) && src.createdAt > 0
        ? Math.trunc(src.createdAt)
        : Math.floor(Date.now() / 1000);
    const summaryLabel = sanitizeSummaryLabel("Course: ", title, slug);

    return {
      event: {
        kind: 30004,
        created_at: createdAt,
        tags,
        content: description,
      },
      summary_label: summaryLabel,
      d_slug: slug,
    };
  }

  function buildLessonEventDraft(input) {
    const src = input && typeof input === "object" ? input : {};
    const slug = String(src.slug || "").trim().toLowerCase();
    if (!isValidClassroomSlug(slug)) {
      throw new Error("Lesson slug must start with a-z or 0-9 and use only lowercase letters, numbers, '-' or '_' (1-128 chars).");
    }
    const title = String(src.title || "").trim();
    if (!title || title.length > 128) {
      throw new Error("Lesson title is required (1 to 128 characters).");
    }
    const summary = String(src.summary || "").trim();
    const courseSlug = String(src.courseSlug || "").trim().toLowerCase();
    if (courseSlug && !isValidClassroomSlug(courseSlug)) {
      throw new Error("Course slug tag must be a valid lowercase slug.");
    }
    const duration = String(src.duration || "").trim();
    const format = String(src.format || "Reading").trim() || "Reading";
    const content = String(src.content || "").trim();
    if (!content) {
      throw new Error("Lesson Markdown content cannot be empty.");
    }

    for (const [label, val] of [
      ["Lesson title", title],
      ["Lesson summary", summary],
      ["Duration", duration],
      ["Format", format],
      ["Lesson content", content],
    ]) {
      const check = detectRawHtmlOrScript(val);
      if (!check.ok) {
        throw new Error(label + ": " + check.reason);
      }
    }

    const tags = [
      ["-"],
      ["d", slug],
      ["title", title],
    ];
    if (summary) tags.push(["summary", summary]);
    if (courseSlug) tags.push(["course", courseSlug]);
    if (duration) tags.push(["duration", duration]);
    if (format) tags.push(["format", format]);

    let quizObj = null;
    if (src.attachQuiz) {
      quizObj = buildQuizSchemaV1({
        quizId: "quiz-" + slug,
        passThresholdPct: src.passThresholdPct,
        questions: src.questions,
      });
      tags.push(["quiz_json", JSON.stringify(quizObj)]);
    }

    const createdAt =
      typeof src.createdAt === "number" && Number.isFinite(src.createdAt) && src.createdAt > 0
        ? Math.trunc(src.createdAt)
        : Math.floor(Date.now() / 1000);
    const summaryLabel = sanitizeSummaryLabel("Lesson: ", title, slug);

    return {
      event: {
        kind: 30023,
        created_at: createdAt,
        tags,
        content,
      },
      summary_label: summaryLabel,
      d_slug: slug,
      quiz: quizObj,
    };
  }

  function makeBlankQuizQuestion(index) {
    return {
      id: "q" + String(index),
      prompt_plain_text: "",
      choices: [
        { id: "a", text_plain_text: "" },
        { id: "b", text_plain_text: "" },
      ],
      correct_choice_id: "a",
      explanation_plain_text: "",
    };
  }

  function makeBlankCourseDraft() {
    return {
      editingSlug: null,
      title: "",
      slug: "",
      slugTouched: false,
      description: "",
      coverImageUrl: null,
      coverPreviewDataUrl: null,
      coverUploading: false,
      coverUploadedSuccess: false,
      coverError: null,
      coverUploadSeq: 0,
      allowedRoles: new Set(["neighbor"]),
      lessonRefs: [],
    };
  }

  function makeBlankLessonDraft() {
    return {
      editingSlug: null,
      title: "",
      slug: "",
      slugTouched: false,
      summary: "",
      courseSlug: "",
      duration: "5 min",
      format: "Reading",
      content: "",
      attachQuiz: false,
      passThresholdPct: 80,
      questions: [makeBlankQuizQuestion(1)],
    };
  }

  function formatCountdownSeconds(expiresAtUnix) {
    const rem = Math.max(0, Math.floor(Number(expiresAtUnix || 0) - Date.now() / 1000));
    const mins = Math.floor(rem / 60);
    const secs = rem % 60;
    return String(mins) + ":" + String(secs).padStart(2, "0");
  }

  function initAdminApp() {
    const appRoot = document.getElementById("app-root");
    const toastStack = document.getElementById("toast-stack");
    if (!appRoot) return;

    const state = {
      view: "login", // "login" | "dashboard"
      activeTab: "map", // "map" | "merchants" | "classroom" | "members" | "audit"
      me: null,
      loginBanner: null,

      // QR login volatile RAM state
      qrChallenge: null,
      qrStatusText: "Generating login QR code\u2026",
      qrError: null,
      qrSecondsLeft: 90,
      qrPollTimer: null,
      qrTickTimer: null,
      nip07Busy: false,

      // Data caches (volatile RAM only)
      mapConfig: null,
      mapDraft: null,
      mapSaving: false,
      osmSyncing: false,
      lastSyncBanner: null,
      selectedMapPin: null,
      mainMapPicker: null,
      miniMapPicker: null,
      shopInviteMapPicker: null,
      claimApproveMapPicker: null,

      verifiedMerchants: [],
      osmExternalMerchants: [],
      merchantsLoaded: false,
      merchantFilter: "all", // "all" | "verified" | "osm"
      merchantSearch: "",
      storefrontFormOpen: false,
      storefrontDraft: null,
      storefrontSaving: false,
      linkingOsmId: null,
      linkingPubkey: "",
      linkingSaving: false,
      confirmDeleteMerchant: null,

      // Merchant Verification Queue & Steward Shop-Linked Invite modal (ADR-0007 §10)
      merchantClaims: [],
      claimsLoaded: false,
      claimsLoading: false,
      claimsShowHistory: false,
      approvingClaim: null,
      rejectingClaimId: null,
      rejectReasonDraft: "",
      claimActionBusy: false,
      shopInviteModal: null,

      // Classroom Authoring & Zero-Custody Phone Signing Queue (ADR-0006 §13)
      classroomSubTab: "courses", // "courses" | "lessons" | "pending"
      classroomCourses: [],
      classroomLessons: [],
      pendingSignRequests: [],
      classroomLoaded: false,
      classroomLoading: false,
      classroomPublishing: false,
      courseDraft: makeBlankCourseDraft(),
      lessonDraft: makeBlankLessonDraft(),
      coverPreviewCache: new Map(),
      coverPreviewInFlight: new Map(),
      coverPreviewFailed: new Set(),
      coverSessionEpoch: 0,
      signPollTimer: null,
      signTickTimer: null,

      members: [],
      membersLoaded: false,
      memberSearch: "",
      memberStatusFilter: "all",
      editingRolesPubkey: null,
      editingRolesDraft: new Set(),
      banningPubkey: null,
      banReasonDraft: "",

      invites: [],
      invitesLoaded: false,
      inviteFormRole: "neighbor",
      inviteFormMaxUses: 1,
      inviteFormTtlHours: 24,
      inviteCreating: false,
      createdInvite: null,
      confirmRevokeInvite: null,

      auditEntries: [],
      auditLoaded: false,
      auditLoading: false,
    };

    const api = root.KijijiApi.createAdminApi({
      onSessionExpired(reason) {
        stopQrTimers();
        clearDashboardVolatileData();
        state.me = null;
        state.view = "login";
        state.loginBanner = {
          kind: "caution",
          text: reason || "Your admin session expired. Please sign in again.",
        };
        render();
        startQrChallenge();
      },
    });

    function showToast(text, kind) {
      if (!toastStack) return;
      const cls =
        kind === "positive" ? "toast toast-positive" : kind === "danger" ? "toast toast-danger" : "toast";
      const iconName =
        kind === "positive" ? "check-circle" : kind === "danger" ? "alert-circle" : "kijiji-k";
      const toast = el("div", { className: cls, role: "status" }, [
        iconEl(iconName, "icon-sm icon-on-dark"),
        el("span", { text }),
      ]);
      toastStack.appendChild(toast);
      window.setTimeout(function () {
        if (toast.parentNode) toast.parentNode.removeChild(toast);
      }, 4200);
    }

    async function copyText(text, label) {
      try {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          await navigator.clipboard.writeText(String(text));
          showToast((label || "Copied") + " copied to clipboard", "positive");
          return;
        }
      } catch {
        // Fallback below
      }
      showToast("Copy unavailable in this browser context", "danger");
    }

    function stopQrTimers() {
      if (state.qrPollTimer) {
        window.clearInterval(state.qrPollTimer);
        state.qrPollTimer = null;
      }
      if (state.qrTickTimer) {
        window.clearInterval(state.qrTickTimer);
        state.qrTickTimer = null;
      }
    }

    function stopSignPollTimers() {
      if (state.signPollTimer) {
        window.clearInterval(state.signPollTimer);
        state.signPollTimer = null;
      }
      if (state.signTickTimer) {
        window.clearInterval(state.signTickTimer);
        state.signTickTimer = null;
      }
    }

    function destroyMapPickers() {
      if (state.mainMapPicker) {
        state.mainMapPicker.destroy();
        state.mainMapPicker = null;
      }
      if (state.miniMapPicker) {
        state.miniMapPicker.destroy();
        state.miniMapPicker = null;
      }
      if (state.shopInviteMapPicker) {
        state.shopInviteMapPicker.destroy();
        state.shopInviteMapPicker = null;
      }
      if (state.claimApproveMapPicker) {
        state.claimApproveMapPicker.destroy();
        state.claimApproveMapPicker = null;
      }
    }

    function clearDashboardVolatileData() {
      stopSignPollTimers();
      destroyMapPickers();
      state.qrChallenge = null;
      state.mapConfig = null;
      state.mapDraft = null;
      state.lastSyncBanner = null;
      state.selectedMapPin = null;
      state.verifiedMerchants = [];
      state.osmExternalMerchants = [];
      state.merchantsLoaded = false;
      state.storefrontFormOpen = false;
      state.storefrontDraft = null;
      state.linkingOsmId = null;
      state.merchantClaims = [];
      state.claimsLoaded = false;
      state.claimsShowHistory = false;
      state.approvingClaim = null;
      state.rejectingClaimId = null;
      state.rejectReasonDraft = "";
      state.shopInviteModal = null;
      state.classroomCourses = [];
      state.classroomLessons = [];
      state.pendingSignRequests = [];
      state.classroomLoaded = false;
      state.classroomSubTab = "courses";
      state.courseDraft = makeBlankCourseDraft();
      state.lessonDraft = makeBlankLessonDraft();
      state.coverSessionEpoch += 1;
      state.coverPreviewCache.clear();
      state.coverPreviewInFlight.clear();
      state.coverPreviewFailed.clear();
      state.members = [];
      state.membersLoaded = false;
      state.invites = [];
      state.invitesLoaded = false;
      state.createdInvite = null;
      state.auditEntries = [];
      state.auditLoaded = false;
    }

    window.addEventListener("pagehide", function () {
      stopQrTimers();
      clearDashboardVolatileData();
    });

    window.addEventListener("keydown", function (evt) {
      if (evt.key !== "Escape") return;
      if (state.shopInviteModal && !state.shopInviteModal.saving) {
        closeShopInviteModal();
      } else if (state.approvingClaim && !state.claimActionBusy) {
        closeClaimApproveModal();
      }
    });

    function getPermissions() {
      const roles = Array.isArray(state.me && state.me.roles)
        ? state.me.roles.map(normalizeRoleId)
        : [];
      const caps = state.me && state.me.capabilities && typeof state.me.capabilities === "object"
        ? state.me.capabilities
        : null;
      const isOwner = roles.includes("owner");
      const isBoardAdmin = roles.includes("board_admin");
      const isModerator = roles.includes("moderator");
      const isEducator = roles.includes("educator");
      const classroomFallback = isOwner || isBoardAdmin || isEducator;
      return {
        roles,
        isOwner,
        isBoardAdmin,
        isModerator,
        isEducator,
        canWriteMap: caps ? Boolean(caps.map_write) : isOwner || isBoardAdmin,
        canWriteMerchants: caps ? Boolean(caps.merchants_write) : isOwner || isBoardAdmin,
        canReadClassroom:
          caps && typeof caps.classroom_read === "boolean" ? Boolean(caps.classroom_read) : classroomFallback,
        canWriteClassroom:
          caps && typeof caps.classroom_write === "boolean" ? Boolean(caps.classroom_write) : classroomFallback,
        canViewMembers: caps ? Boolean(caps.members_read) : isOwner || isBoardAdmin || isModerator,
        canManageRoles: caps ? Boolean(caps.members_manage_roles) : isOwner || isBoardAdmin,
        canViewInvites: caps ? Boolean(caps.invites_read) : isOwner || isBoardAdmin || isModerator,
        canManageInvites: caps ? Boolean(caps.invites_write) : isOwner || isBoardAdmin,
        canBanNonStewards: caps ? Boolean(caps.members_ban) : isOwner || isBoardAdmin || isModerator,
        canViewAudit: caps ? Boolean(caps.audit_log_read) : isOwner || isBoardAdmin || isModerator,
      };
    }

    function getPendingClaimsCount() {
      let count = 0;
      for (let i = 0; i < state.merchantClaims.length; i += 1) {
        if (state.merchantClaims[i].status === "pending") count += 1;
      }
      return count;
    }

    function findMemberHandleByPubkey(pubkey) {
      const clean = String(pubkey || "").toLowerCase();
      for (let i = 0; i < state.members.length; i += 1) {
        if (state.members[i].pubkey === clean && state.members[i].primary_handle) {
          return state.members[i].primary_handle;
        }
      }
      return null;
    }

    function getMapPins() {
      return buildMapPins(state.verifiedMerchants, state.osmExternalMerchants);
    }

    async function completeSignIn() {
      stopQrTimers();
      state.qrChallenge = null;
      const me = await api.getMe();
      state.me = me;
      state.view = "dashboard";
      state.activeTab = "map";
      state.loginBanner = null;
      render();
      const perms = getPermissions();
      const bootJobs = [loadTabData("map")];
      if (perms.canReadClassroom) {
        bootJobs.push(loadClassroom(true));
      }
      await Promise.all(bootJobs);
      render();
    }

    async function startQrChallenge() {
      stopQrTimers();
      state.qrChallenge = null;
      state.qrError = null;
      state.qrStatusText = "Generating login QR code\u2026";
      state.qrSecondsLeft = 90;
      render();

      try {
        const ch = await api.createQrChallenge();
        state.qrChallenge = ch;
        const nowSec = Math.floor(Date.now() / 1000);
        const remaining =
          typeof ch.expires_at_unix === "number" && ch.expires_at_unix > nowSec
            ? Math.min(90, ch.expires_at_unix - nowSec)
            : 90;
        state.qrSecondsLeft = remaining;
        state.qrStatusText = "Waiting for approval in Kijiji App\u2026";
        render();

        state.qrTickTimer = window.setInterval(function () {
          if (!state.qrChallenge) {
            stopQrTimers();
            return;
          }
          state.qrSecondsLeft = Math.max(0, state.qrSecondsLeft - 1);
          const prog = document.getElementById("qr-progress-bar");
          const lbl = document.getElementById("qr-countdown-label");
          if (prog) prog.value = state.qrSecondsLeft;
          if (lbl) {
            lbl.textContent =
              state.qrSecondsLeft > 0
                ? "Expires in " + String(state.qrSecondsLeft) + " s"
                : "Expired";
          }
          if (state.qrSecondsLeft <= 0) {
            stopQrTimers();
            state.qrStatusText = "QR code expired \u2014 click Refresh QR to generate a new one.";
            render();
          }
        }, 1000);

        state.qrPollTimer = window.setInterval(async function () {
          if (!state.qrChallenge || state.view !== "login") {
            stopQrTimers();
            return;
          }
          const challengeId = state.qrChallenge.challenge_id;
          const pollSecret = state.qrChallenge.poll_secret;
          try {
            const res = await api.pollQrChallenge(challengeId, pollSecret);
            if (!res) return;
            if (res.status === "approved") {
              stopQrTimers();
              showToast("Approved from Kijiji App", "positive");
              await completeSignIn();
            } else if (res.status === "expired") {
              stopQrTimers();
              state.qrSecondsLeft = 0;
              state.qrStatusText = "QR code expired \u2014 click Refresh QR to generate a new one.";
              render();
            }
          } catch (err) {
            // Stop polling cleanly when challenge expired, invalidated, or rate-limited
            if (
              err &&
              (err.status === 401 ||
                err.status === 404 ||
                err.status === 410 ||
                err.status === 429 ||
                err.code === "ADMIN_QR_POLL_INVALID")
            ) {
              stopQrTimers();
              state.qrSecondsLeft = 0;
              if (err.status === 401 || err.code === "ADMIN_QR_POLL_INVALID") {
                state.qrError = null;
                state.qrStatusText = "QR code expired \u2014 click Refresh QR to generate a new one.";
              } else {
                state.qrError = err.message;
              }
              render();
            }
          }
        }, 2000);
      } catch (err) {
        state.qrError = err ? err.message : "Could not request QR challenge from community relay.";
        state.qrStatusText = "";
        render();
      }
    }

    async function handleNip07Login() {
      if (state.nip07Busy) return;
      state.nip07Busy = true;
      state.loginBanner = null;
      render();
      try {
        await api.loginWithNip07();
        showToast("Signed in with Nostr Extension (NIP-07)", "positive");
        await completeSignIn();
      } catch (err) {
        state.loginBanner = {
          kind: "danger",
          text: err ? err.message : "Nostr extension sign-in failed.",
        };
      } finally {
        state.nip07Busy = false;
        render();
      }
    }

    async function handleSignOut() {
      stopQrTimers();
      await api.logout();
      clearDashboardVolatileData();
      state.me = null;
      state.view = "login";
      state.loginBanner = {
        kind: "info",
        text: "Signed out. Volatile session memory cleared.",
      };
      render();
      startQrChallenge();
    }

    async function loadMerchantClaims(silent) {
      const perms = getPermissions();
      if (!perms.canWriteMerchants) return;
      state.claimsLoading = true;
      try {
        const res = await api.getMerchantClaims();
        const rawClaims = Array.isArray(res && res.claims) ? res.claims : [];
        state.merchantClaims = rawClaims.map(normalizeMerchantClaim);
        state.claimsLoaded = true;
      } catch (err) {
        if (!silent) {
          showToast(err ? err.message : "Could not load merchant verification claims", "danger");
        }
      } finally {
        state.claimsLoading = false;
      }
    }

    function syncClassroomPendingPolling() {
      stopSignPollTimers();
      if (
        state.view !== "dashboard" ||
        state.activeTab !== "classroom" ||
        state.pendingSignRequests.length === 0
      ) {
        return;
      }

      state.signTickTimer = window.setInterval(function () {
        if (state.view !== "dashboard" || state.activeTab !== "classroom") {
          stopSignPollTimers();
          return;
        }
        const nodes = document.querySelectorAll("[data-sign-expires]");
        for (let i = 0; i < nodes.length; i += 1) {
          const exp = Number(nodes[i].getAttribute("data-sign-expires") || 0);
          nodes[i].textContent = "Expires in " + formatCountdownSeconds(exp);
        }
      }, 1000);

      state.signPollTimer = window.setInterval(async function () {
        if (state.view !== "dashboard" || state.activeTab !== "classroom") {
          stopSignPollTimers();
          return;
        }
        const prevMap = new Map(state.pendingSignRequests.map((r) => [r.req_id, r]));
        try {
          const res = await api.getPendingSignRequests();
          const nextReqs = (Array.isArray(res && res.requests) ? res.requests : []).map(normalizeSignRequest);
          const nextIds = new Set(nextReqs.map((r) => r.req_id));
          let resolvedAny = false;
          for (const prevId of prevMap.keys()) {
            if (!nextIds.has(prevId)) {
              resolvedAny = true;
              break;
            }
          }
          state.pendingSignRequests = nextReqs;
          if (resolvedAny) {
            const full = await api.getClassroom();
            const norm = normalizeClassroomResponse(full);
            state.classroomCourses = norm.courses;
            state.classroomLessons = norm.lessons;
            state.pendingSignRequests = norm.pending_sign_requests;
            showToast("Phone signature received \u2014 Classroom updated!", "positive");
            syncClassroomPendingPolling();
            render();
            return;
          }
          if (state.pendingSignRequests.length === 0) {
            stopSignPollTimers();
            render();
            return;
          }
          // Update banner in place without disrupting active form typing
          const slot = document.getElementById("classroom-pending-banner-slot");
          if (slot) {
            const banner = renderPendingSignBanner();
            if (banner) {
              slot.replaceChildren(banner);
            } else {
              slot.replaceChildren();
            }
          }
          if (state.classroomSubTab === "pending") {
            render();
          }
        } catch {
          // Keep polling quietly on transient network hiccups; 401 triggers onSessionExpired
        }
      }, 3000);
    }

    async function loadClassroom(silent) {
      const perms = getPermissions();
      if (!perms.canReadClassroom) return;
      state.classroomLoading = true;
      state.coverPreviewFailed.clear();
      try {
        const res = await api.getClassroom();
        const norm = normalizeClassroomResponse(res);
        state.classroomCourses = norm.courses;
        state.classroomLessons = norm.lessons;
        state.pendingSignRequests = norm.pending_sign_requests;
        state.classroomLoaded = true;
      } catch (err) {
        if (!silent) {
          showToast(err ? err.message : "Could not load Classroom content", "danger");
        }
      } finally {
        state.classroomLoading = false;
        syncClassroomPendingPolling();
      }
    }

    async function loadMapAndMerchants() {
      const perms = getPermissions();
      const jobs = [api.getMapConfig(), api.getMerchants()];
      if (perms.canWriteMerchants) {
        jobs.push(api.getMerchantClaims());
      }
      const results = await Promise.allSettled(jobs);
      const cfgRes = results[0];
      const merchRes = results[1];
      const claimsRes = perms.canWriteMerchants ? results[2] : null;

      if (cfgRes.status === "fulfilled" && cfgRes.value) {
        const normCfg = normalizeMapConfig(cfgRes.value);
        state.mapConfig = normCfg;
        state.mapDraft = {
          center_lat: normCfg.center_lat,
          center_lon: normCfg.center_lon,
          radius_meters: normCfg.radius_meters,
          tile_proxy_enabled: normCfg.tile_proxy_enabled,
          osm_sync_enabled: normCfg.osm_sync_enabled,
        };
      } else if (cfgRes.status === "rejected") {
        showToast(cfgRes.reason.message || "Could not load map settings", "danger");
      }

      if (merchRes.status === "fulfilled" && merchRes.value) {
        const normMerch = normalizeMerchantsResponse(merchRes.value);
        state.verifiedMerchants = normMerch.verified_merchants;
        state.osmExternalMerchants = normMerch.external_osm_merchants;
        state.merchantsLoaded = true;
      } else if (merchRes.status === "rejected") {
        showToast(merchRes.reason.message || "Could not load merchants", "danger");
      }

      if (claimsRes && claimsRes.status === "fulfilled" && claimsRes.value) {
        const rawClaims = Array.isArray(claimsRes.value.claims) ? claimsRes.value.claims : [];
        state.merchantClaims = rawClaims.map(normalizeMerchantClaim);
        state.claimsLoaded = true;
      }
    }

    async function loadMembersAndInvites() {
      const perms = getPermissions();
      const tasks = [];
      if (perms.canViewMembers) {
        tasks.push(
          api.getMembers().then((res) => {
            const rawMembers = Array.isArray(res && res.members) ? res.members : [];
            state.members = rawMembers.map(normalizeMember);
            state.membersLoaded = true;
          }),
        );
      }
      if (perms.canViewInvites) {
        tasks.push(
          api.getInvites().then((res) => {
            const rawInvites = Array.isArray(res && res.invites) ? res.invites : [];
            state.invites = rawInvites.map(normalizeInvite);
            state.invitesLoaded = true;
          }),
        );
      }
      const results = await Promise.allSettled(tasks);
      for (let i = 0; i < results.length; i += 1) {
        if (results[i].status === "rejected") {
          showToast(results[i].reason.message || "Failed to load members or invites", "danger");
        }
      }
    }

    async function loadAuditLog() {
      state.auditLoading = true;
      render();
      try {
        const res = await api.getAuditLog();
        state.auditEntries = Array.isArray(res && res.entries) ? res.entries : [];
        state.auditLoaded = true;
      } catch (err) {
        showToast(err ? err.message : "Could not load audit log", "danger");
      } finally {
        state.auditLoading = false;
        render();
      }
    }

    async function loadTabData(tab) {
      const perms = getPermissions();
      if (tab === "map") {
        await loadMapAndMerchants();
        render();
      } else if (tab === "merchants") {
        const jobs = [loadMapAndMerchants()];
        if (perms.canViewMembers && !state.membersLoaded) {
          jobs.push(
            api
              .getMembers()
              .then((res) => {
                const rawMembers = Array.isArray(res && res.members) ? res.members : [];
                state.members = rawMembers.map(normalizeMember);
                state.membersLoaded = true;
              })
              .catch(() => {}),
          );
        }
        await Promise.all(jobs);
        render();
      } else if (tab === "classroom" && perms.canReadClassroom) {
        await loadClassroom(false);
        render();
      } else if (tab === "members") {
        await loadMembersAndInvites();
        render();
      } else if (tab === "audit") {
        await loadAuditLog();
      }
    }

    function switchTab(tab) {
      if (state.activeTab === tab) return;
      destroyMapPickers();
      stopSignPollTimers();
      state.activeTab = tab;
      render();
      loadTabData(tab);
    }

    function getVerifiedMerchantMembers() {
      return state.members.filter(function (m) {
        const roles = Array.isArray(m.roles) ? m.roles.map(normalizeRoleId) : [];
        return !m.is_banned && roles.includes("verified_merchant");
      });
    }

    // ==================== LOGIN SCREEN ====================

    function renderLoginView() {
      const shell = el("div", { className: "login-shell" });

      const hero = el("div", { className: "login-hero" }, [
        el("div", { className: "login-hero-medallion" }, iconEl("kijiji-k", "icon-xl")),
        el("h1", { text: "Kijiji Community Admin" }),
        el("p", {
          text: "Passwordless local administration. Your private keys stay strictly on your own device.",
        }),
      ]);
      shell.appendChild(hero);

      if (state.loginBanner) {
        const bannerCls = "banner banner-" + state.loginBanner.kind;
        shell.appendChild(
          el("div", { className: bannerCls, role: "alert" }, [
            iconEl(state.loginBanner.kind === "danger" ? "alert-circle" : "check-circle", "icon-sm"),
            el("span", { text: state.loginBanner.text }),
          ]),
        );
      }

      const grid = el("div", { className: "login-grid" });

      // Option 1: Workshop QR Card
      const qrCard = el("section", { className: "card login-card" });
      qrCard.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h2", { className: "card-title" }, [
              iconEl("qr-code"),
              "Scan with Kijiji App (Workshop)",
            ]),
            el("p", {
              className: "card-subtitle",
              text: "Open Workshop \u2192 Admin Dashboard Login in your Kijiji app and scan or enter the 8-character code.",
            }),
          ]),
          el("span", { className: "pill pill-gold", text: "Recommended" }),
        ]),
      );

      const qrStage = el("div", { className: "qr-stage" });

      if (state.qrError) {
        qrStage.appendChild(
          el("div", { className: "banner banner-danger" }, [
            iconEl("alert-circle", "icon-sm icon-danger"),
            el("span", { text: state.qrError }),
          ]),
        );
      } else if (state.qrChallenge) {
        const canvas = el("canvas", {
          className: "qr-canvas",
          "aria-label": "Kijiji Admin Login QR Code",
        });
        const frame = el("div", { className: "qr-canvas-frame" }, canvas);
        qrStage.appendChild(frame);

        try {
          root.KijijiQr.renderToCanvas(canvas, state.qrChallenge.qr_uri, {
            pixelSize: 240,
            quietZone: 4,
            darkColor: "#1E1512",
            lightColor: "#FFFFFF",
          });
        } catch (err) {
          qrStage.appendChild(
            el("div", { className: "banner banner-danger", text: "Could not render QR matrix: " + err.message }),
          );
        }

        const shortCodeDisplay = formatShortCode(state.qrChallenge.short_code || "");
        const copyCodeBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
          iconEl("copy", "icon-sm"),
          "Copy Code",
        ]);
        copyCodeBtn.addEventListener("click", function () {
          copyText(state.qrChallenge.short_code || "", "8-character login code");
        });

        qrStage.appendChild(
          el("div", { className: "short-code-box" }, [
            el("span", { className: "short-code-label", text: "Or Type 8-Character Code in Workshop" }),
            el("div", { className: "short-code-value", text: shortCodeDisplay }),
            copyCodeBtn,
          ]),
        );

        qrStage.appendChild(
          el("div", { className: "sas-box" }, [
            el("div", null, [
              el("div", { className: "short-code-label", text: "4-Digit Verification Code (SAS)" }),
              el("div", {
                className: "field-hint",
                text: "Verify this code matches inside Kijiji before approving.",
              }),
            ]),
            el("span", { className: "sas-code", text: String(state.qrChallenge.sas_code || "----") }),
          ]),
        );

        const prog = el("progress", {
          id: "qr-progress-bar",
          className: "qr-progress",
          max: "90",
        });
        prog.value = state.qrSecondsLeft;

        qrStage.appendChild(
          el("div", { className: "qr-timer-row" }, [
            prog,
            el("div", { className: "qr-timer-meta" }, [
              el("span", { text: state.qrStatusText }),
              el("strong", {
                id: "qr-countdown-label",
                text:
                  state.qrSecondsLeft > 0
                    ? "Expires in " + String(state.qrSecondsLeft) + " s"
                    : "Expired",
              }),
            ]),
          ]),
        );
      } else {
        qrStage.appendChild(el("p", { className: "card-subtitle", text: state.qrStatusText }));
      }

      const refreshQrBtn = el("button", { type: "button", className: "btn btn-secondary" }, [
        iconEl("refresh", "icon-sm"),
        "Refresh QR",
      ]);
      refreshQrBtn.addEventListener("click", startQrChallenge);
      qrStage.appendChild(refreshQrBtn);
      qrCard.appendChild(qrStage);

      // Option 2: Browser NIP-07 Card
      const nip07Detected = api.hasNip07Extension();
      const nip07Card = el("section", { className: "card login-card" });
      nip07Card.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h2", { className: "card-title" }, [
              iconEl("key"),
              "Browser Nostr Extension (NIP-07)",
            ]),
            el("p", {
              className: "card-subtitle",
              text: "Sign in with one click using a desktop browser signer extension.",
            }),
          ]),
          el("span", {
            className: nip07Detected ? "pill pill-positive" : "pill pill-neutral",
            text: nip07Detected ? "Extension Detected" : "Not Detected",
          }),
        ]),
      );

      nip07Card.appendChild(
        el("div", { className: nip07Detected ? "banner banner-positive" : "banner banner-info" }, [
          iconEl(nip07Detected ? "check-circle" : "alert-circle", "icon-sm"),
          el("span", {
            text: nip07Detected
              ? "A NIP-07 browser extension is ready. Every mutating admin action will request a fresh NIP-98 signature."
              : "No browser extension found. Install a NIP-07 signer extension (such as Alby or nos2x), or simply scan the QR code with your Kijiji mobile app.",
          }),
        ]),
      );

      const nip07Btn = el(
        "button",
        {
          type: "button",
          className: "btn btn-primary",
          disabled: state.nip07Busy || !nip07Detected,
        },
        [
          iconEl("key", "icon-sm"),
          state.nip07Busy ? "Waiting for Extension Signature\u2026" : "Sign in with Nostr Extension",
        ],
      );
      nip07Btn.addEventListener("click", handleNip07Login);
      nip07Card.appendChild(nip07Btn);

      nip07Card.appendChild(
        el("div", { className: "card card-compact" }, [
          el("div", { className: "toggle-title", text: "Security Guarantees" }),
          el("p", {
            className: "field-hint",
            text: "Zero passwords, zero private key paste boxes, zero cookies or browser disk caches. Closing or leaving this tab immediately clears your volatile RAM session.",
          }),
        ]),
      );

      grid.appendChild(qrCard);
      grid.appendChild(nip07Card);
      shell.appendChild(grid);
      return shell;
    }

    // ==================== AUTHENTICATED SHELL ====================

    function renderTopBar(perms) {
      const me = state.me || {};
      const authMeta = api.getAuthMeta();
      const methodLabel = (me.auth_method || authMeta.authMethod) === "nip07" ? "NIP-07" : "Kijiji App";
      const methodIcon = methodLabel === "NIP-07" ? "key" : "qr-code";

      const copyPubkeyBtn = el(
        "button",
        {
          type: "button",
          className: "btn btn-topbar btn-sm mono",
          title: "Copy your full public key",
        },
        [iconEl("copy", "icon-sm icon-on-dark"), shortHex(me.pubkey, 8, 6)],
      );
      copyPubkeyBtn.addEventListener("click", function () {
        copyText(me.pubkey || "", "Pubkey");
      });

      const rolePills = perms.roles.slice(0, 2).map((r) =>
        el("span", { className: r === "owner" ? "pill pill-gold" : "pill pill-espresso", text: roleLabel(r) }),
      );

      const signOutBtn = el("button", { type: "button", className: "btn btn-topbar btn-sm" }, [
        iconEl("logout", "icon-sm icon-on-dark"),
        "Sign Out",
      ]);
      signOutBtn.addEventListener("click", handleSignOut);

      return el("header", { className: "topbar" }, [
        el("div", { className: "topbar-inner" }, [
          el("div", { className: "brand-lockup" }, [
            el("div", { className: "brand-medallion" }, iconEl("kijiji-k", "icon-lg")),
            el("div", { className: "brand-text" }, [
              el("h1", { className: "brand-title", text: me.community_name || "Kijiji Community" }),
              el("span", {
                className: "brand-subtitle",
                text: (me.community_slug ? me.community_slug + " \u00B7 " : "") + (me.relay_origin || window.location.origin),
              }),
            ]),
          ]),
          el("div", { className: "topbar-meta" }, [
            copyPubkeyBtn,
            ...rolePills,
            el("span", { className: "pill pill-espresso" }, [
              iconEl(methodIcon, "icon-sm icon-on-dark"),
              methodLabel,
            ]),
            signOutBtn,
          ]),
        ]),
      ]);
    }

    function renderNavBar(perms) {
      const pendingClaimsCount = perms.canWriteMerchants ? getPendingClaimsCount() : 0;
      const pendingSignsCount = perms.canReadClassroom ? state.pendingSignRequests.length : 0;
      const tabs = [
        { id: "map", label: "Map & Location", icon: "map", visible: true, badge: 0 },
        {
          id: "merchants",
          label: "Merchants",
          icon: "market-stall",
          visible: true,
          badge: pendingClaimsCount,
          badgeLabel: "pending merchant claims",
        },
        {
          id: "classroom",
          label: "Classroom",
          icon: "graduation-cap",
          visible: perms.canReadClassroom,
          badge: pendingSignsCount,
          badgeLabel: "pending phone signatures",
        },
        { id: "members", label: "Members & Invites", icon: "people", visible: perms.canViewMembers, badge: 0 },
        { id: "audit", label: "Audit Log", icon: "history", visible: perms.canViewAudit, badge: 0 },
      ];

      const inner = el("div", { className: "nav-bar-inner", role: "tablist" });
      for (let i = 0; i < tabs.length; i += 1) {
        const t = tabs[i];
        if (!t.visible) continue;
        const active = state.activeTab === t.id;
        const btnChildren = [iconEl(t.icon, "icon-sm"), t.label];
        if (t.badge > 0) {
          btnChildren.push(
            el("span", {
              className: "nav-tab-badge",
              "aria-label": String(t.badge) + " " + (t.badgeLabel || "pending"),
              text: String(t.badge),
            }),
          );
        }
        const btn = el(
          "button",
          {
            type: "button",
            role: "tab",
            "aria-selected": active ? "true" : "false",
            className: active ? "nav-tab is-active" : "nav-tab",
          },
          btnChildren,
        );
        btn.addEventListener("click", function () {
          switchTab(t.id);
        });
        inner.appendChild(btn);
      }

      return el("nav", { className: "nav-bar", "aria-label": "Admin sections" }, inner);
    }

    // ==================== TAB 1: MAP & LOCATION ====================

    function renderMapTab(perms) {
      const wrap = el("div", { className: "stack-lg" });

      if (!perms.canWriteMap) {
        wrap.appendChild(
          el("div", { className: "banner banner-info" }, [
            iconEl("shield", "icon-sm"),
            el("span", {
              text: "Read-only view. Only Owner or Board Admin roles can modify community map location or run OpenStreetMap sync.",
            }),
          ]),
        );
      }

      if (!state.mapConfig || !state.mapDraft) {
        wrap.appendChild(
          el("div", { className: "card empty-state" }, [
            iconEl("map", "icon-xl"),
            el("p", { text: "Loading community map configuration\u2026" }),
          ]),
        );
        return wrap;
      }

      const cfg = state.mapConfig;
      const draft = state.mapDraft;
      const preset = root.KijijiMapPicker.getRadiusPreset(draft.radius_meters);
      const derivedBbox = root.KijijiMapPicker.deriveBoundingBox(
        draft.center_lat,
        draft.center_lon,
        draft.radius_meters,
      );

      const pinnedVerifiedCount = state.verifiedMerchants.filter((m) => m.has_storefront).length;
      const unlinkedOsmCount = state.osmExternalMerchants.filter((m) => !m.linked_to_merchant_pubkey).length;

      // Stats Strip
      wrap.appendChild(
        el("div", { className: "stats-grid" }, [
          el("div", { className: "stat-card" }, [
            el("div", { className: "stat-label", text: "Radius & Zoom Lock" }),
            el("div", { className: "stat-value", text: preset.label }),
            el("div", {
              className: "stat-hint",
              text: "Locked z" + String(preset.minZoom) + "\u2013z" + String(preset.maxZoom) + " (default z" + String(preset.defaultZoom) + ")",
            }),
          ]),
          el("div", { className: "stat-card" }, [
            el("div", { className: "stat-label", text: "Verified on Kijiji" }),
            el("div", {
              className: "stat-value",
              text: String(pinnedVerifiedCount),
            }),
            el("div", {
              className: "stat-hint",
              text: String(state.verifiedMerchants.length) + " verified merchant(s) total",
            }),
          ]),
          el("div", { className: "stat-card" }, [
            el("div", { className: "stat-label", text: "OpenStreetMap External" }),
            el("div", {
              className: "stat-value",
              text: String(unlinkedOsmCount),
            }),
            el("div", { className: "stat-hint", text: "Unlinked Bitcoin shops in radius" }),
          ]),
          el("div", { className: "stat-card" }, [
            el("div", { className: "stat-label", text: "Last OpenStreetMap Sync" }),
            el("div", { className: "stat-value", text: cfg.last_osm_sync_unix ? "Synced" : "Not Yet" }),
            el("div", { className: "stat-hint", text: formatUnixTime(cfg.last_osm_sync_unix) }),
          ]),
        ]),
      );

      if (state.lastSyncBanner) {
        wrap.appendChild(
          el("div", { className: "banner banner-positive", role: "status" }, [
            iconEl("check-circle", "icon-sm icon-positive"),
            el("span", { text: state.lastSyncBanner }),
          ]),
        );
      }

      const layout = el("div", { className: "map-layout" });

      // Left: Interactive Local Bitcoin Map Card
      const mapCard = el("section", { className: "card" });
      mapCard.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h2", { className: "card-title" }, [iconEl("map"), "Local Bitcoin Map"]),
            el("p", {
              className: "card-subtitle",
              text: perms.canWriteMap
                ? "Click anywhere on the map to move the community center. Drag to pan, or click a pin to inspect."
                : "Drag to pan and click any pin to inspect community and OpenStreetMap merchants.",
            }),
          ]),
          el("span", {
            className: cfg.configured_in_db ? "pill pill-positive" : "pill pill-neutral",
            text: cfg.configured_in_db ? "DB Config Active" : "Default .env Config",
          }),
        ]),
      );

      const mapHost = el("div", { id: "admin-main-map-host" });
      mapCard.appendChild(mapHost);

      mapCard.appendChild(
        el("div", { className: "map-legend" }, [
          el("span", { className: "legend-item" }, [
            el("span", { className: "legend-dot legend-dot-center" }),
            "Community Center & Radius",
          ]),
          el("span", { className: "legend-item" }, [
            el("span", { className: "legend-dot legend-dot-verified" }),
            "Verified on Kijiji (" + String(pinnedVerifiedCount) + ")",
          ]),
          el("span", { className: "legend-item" }, [
            el("span", { className: "legend-dot legend-dot-osm" }),
            "OpenStreetMap \u00B7 No Account (" + String(unlinkedOsmCount) + ")",
          ]),
        ]),
      );

      const pinDetailSlot = el("div", { id: "map-pin-detail-slot" });
      if (state.selectedMapPin) {
        pinDetailSlot.appendChild(renderSelectedPinCard(state.selectedMapPin));
      }
      mapCard.appendChild(pinDetailSlot);

      // Right: Settings Form Card
      const formCard = el("section", { className: "card" });
      formCard.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h2", { className: "card-title" }, [iconEl("location"), "Location & Sync Settings"]),
            el("p", {
              className: "card-subtitle",
              text: "Defines the community bounding box, tile proxy lock, and OpenStreetMap Overpass area.",
            }),
          ]),
        ]),
      );

      const form = el("form", { className: "form-stack" });

      const latInput = el("input", {
        id: "map-center-lat",
        className: "input input-mono",
        type: "number",
        step: "0.00001",
        min: "-85.0511",
        max: "85.0511",
        required: true,
        disabled: !perms.canWriteMap,
        value: draft.center_lat.toFixed(5),
      });
      const lonInput = el("input", {
        id: "map-center-lon",
        className: "input input-mono",
        type: "number",
        step: "0.00001",
        min: "-180",
        max: "180",
        required: true,
        disabled: !perms.canWriteMap,
        value: draft.center_lon.toFixed(5),
      });

      const bboxPreview = el("div", {
        id: "map-bbox-preview",
        className: "field-hint mono",
        text:
          "BBox: " +
          derivedBbox.min_lat.toFixed(5) +
          ", " +
          derivedBbox.min_lon.toFixed(5) +
          " \u2192 " +
          derivedBbox.max_lat.toFixed(5) +
          ", " +
          derivedBbox.max_lon.toFixed(5),
      });

      function syncMapFromDraft(recenter) {
        const nextPreset = root.KijijiMapPicker.getRadiusPreset(draft.radius_meters);
        const nextBox = root.KijijiMapPicker.deriveBoundingBox(
          draft.center_lat,
          draft.center_lon,
          draft.radius_meters,
        );
        bboxPreview.textContent =
          "BBox: " +
          nextBox.min_lat.toFixed(5) +
          ", " +
          nextBox.min_lon.toFixed(5) +
          " \u2192 " +
          nextBox.max_lat.toFixed(5) +
          ", " +
          nextBox.max_lon.toFixed(5);
        if (state.mainMapPicker) {
          state.mainMapPicker.setState({
            centerLat: draft.center_lat,
            centerLon: draft.center_lon,
            radiusMeters: nextPreset.radiusMeters,
            minZoom: nextPreset.minZoom,
            defaultZoom: nextPreset.defaultZoom,
            maxZoom: nextPreset.maxZoom,
            tileProxyEnabled: draft.tile_proxy_enabled,
            recenter: Boolean(recenter),
          });
        }
      }

      latInput.addEventListener("input", function () {
        const val = Number.parseFloat(latInput.value);
        if (Number.isFinite(val)) {
          draft.center_lat = val;
          syncMapFromDraft(false);
        }
      });
      lonInput.addEventListener("input", function () {
        const val = Number.parseFloat(lonInput.value);
        if (Number.isFinite(val)) {
          draft.center_lon = val;
          syncMapFromDraft(false);
        }
      });

      form.appendChild(
        el("div", { className: "form-grid-2" }, [
          el("div", { className: "field" }, [
            el("label", { for: "map-center-lat", text: "Center Latitude" }),
            latInput,
          ]),
          el("div", { className: "field" }, [
            el("label", { for: "map-center-lon", text: "Center Longitude" }),
            lonInput,
          ]),
        ]),
      );

      // Radius Preset Pills
      const radiusField = el("div", { className: "field" }, [
        el("label", { text: "Community Radius Preset" }),
      ]);
      const radiusGrid = el("div", { className: "radius-grid" });
      for (let i = 0; i < root.KijijiMapPicker.RADIUS_PRESETS.length; i += 1) {
        const rp = root.KijijiMapPicker.RADIUS_PRESETS[i];
        const isActive = draft.radius_meters === rp.radiusMeters;
        const pillBtn = el(
          "button",
          {
            type: "button",
            className: isActive ? "radius-pill is-active" : "radius-pill",
            disabled: !perms.canWriteMap,
          },
          [
            el("span", { className: "radius-pill-label", text: rp.label }),
            el("span", {
              className: "radius-pill-meta",
              text: "Locked min z" + String(rp.minZoom) + " \u00B7 default z" + String(rp.defaultZoom),
            }),
          ],
        );
        pillBtn.addEventListener("click", function () {
          draft.radius_meters = rp.radiusMeters;
          const allBtns = radiusGrid.querySelectorAll(".radius-pill");
          for (let j = 0; j < allBtns.length; j += 1) {
            allBtns[j].classList.toggle("is-active", j === i);
          }
          syncMapFromDraft(true);
        });
        radiusGrid.appendChild(pillBtn);
      }
      radiusField.appendChild(radiusGrid);
      radiusField.appendChild(bboxPreview);
      form.appendChild(radiusField);

      // Toggles
      const tileToggle = el("input", {
        id: "toggle-tile-proxy",
        type: "checkbox",
        checked: draft.tile_proxy_enabled,
        disabled: !perms.canWriteMap,
      });
      tileToggle.addEventListener("change", function () {
        draft.tile_proxy_enabled = tileToggle.checked;
        syncMapFromDraft(false);
      });

      const osmToggle = el("input", {
        id: "toggle-osm-sync",
        type: "checkbox",
        checked: draft.osm_sync_enabled,
        disabled: !perms.canWriteMap,
      });
      osmToggle.addEventListener("change", function () {
        draft.osm_sync_enabled = osmToggle.checked;
      });

      form.appendChild(
        el("label", { className: "toggle-row", for: "toggle-tile-proxy" }, [
          el("div", null, [
            el("div", { className: "toggle-title", text: "Map Tile Proxy Enabled" }),
            el("div", {
              className: "toggle-desc",
              text: "Serve OpenStreetMap tiles privately through this community relay (/tiles/*) with zero member IP leaks.",
            }),
          ]),
          tileToggle,
        ]),
      );

      form.appendChild(
        el("label", { className: "toggle-row", for: "toggle-osm-sync" }, [
          el("div", null, [
            el("div", { className: "toggle-title", text: "OpenStreetMap Sync Enabled" }),
            el("div", {
              className: "toggle-desc",
              text: "Pull public Bitcoin-accepting shops inside this radius from OpenStreetMap Overpass.",
            }),
          ]),
          osmToggle,
        ]),
      );

      const saveBtn = el(
        "button",
        {
          type: "submit",
          className: "btn btn-primary",
          disabled: !perms.canWriteMap || state.mapSaving,
        },
        [iconEl("check-circle", "icon-sm"), state.mapSaving ? "Saving\u2026" : "Save Map Settings"],
      );

      const syncBtn = el(
        "button",
        {
          type: "button",
          className: "btn btn-espresso",
          disabled: !perms.canWriteMap || state.osmSyncing,
        },
        [
          iconEl("sync", "icon-sm icon-on-dark"),
          state.osmSyncing ? "Syncing OpenStreetMap\u2026" : "Sync OpenStreetMap Now",
        ],
      );

      form.addEventListener("submit", async function (evt) {
        evt.preventDefault();
        if (!perms.canWriteMap || state.mapSaving) return;
        state.mapSaving = true;
        render();
        try {
          const saved = await api.putMapConfig(draft);
          if (saved) {
            const normSaved = normalizeMapConfig(saved);
            state.mapConfig = normSaved;
            state.mapDraft = {
              center_lat: normSaved.center_lat,
              center_lon: normSaved.center_lon,
              radius_meters: normSaved.radius_meters,
              tile_proxy_enabled: normSaved.tile_proxy_enabled,
              osm_sync_enabled: normSaved.osm_sync_enabled,
            };
          }
          showToast("Community map settings saved", "positive");
          if (state.mainMapPicker) {
            state.mainMapPicker.clearTileCache();
          }
        } catch (err) {
          showToast(err ? err.message : "Could not save map settings", "danger");
        } finally {
          state.mapSaving = false;
          render();
        }
      });

      syncBtn.addEventListener("click", async function () {
        if (!perms.canWriteMap || state.osmSyncing) return;
        state.osmSyncing = true;
        state.lastSyncBanner = null;
        render();
        try {
          const res = await api.syncOsmNow();
          const { syncedCount, droppedCount } = extractOsmSyncCounts(res);
          state.lastSyncBanner =
            "OpenStreetMap sync complete: " +
            String(syncedCount) +
            " Bitcoin shop(s) synced inside community radius" +
            (droppedCount > 0 ? " (" + String(droppedCount) + " outside radius filtered out)." : ".");
          showToast("Synced " + String(syncedCount) + " OpenStreetMap shop(s)", "positive");
          await loadMapAndMerchants();
        } catch (err) {
          showToast(err ? err.message : "OpenStreetMap sync failed", "danger");
        } finally {
          state.osmSyncing = false;
          render();
        }
      });

      form.appendChild(el("div", { className: "btn-row" }, [saveBtn, syncBtn]));
      formCard.appendChild(form);

      layout.appendChild(mapCard);
      layout.appendChild(formCard);
      wrap.appendChild(layout);

      // Mount canvas MapPicker on next microtask once attached to DOM
      window.setTimeout(function () {
        const host = document.getElementById("admin-main-map-host");
        if (!host || state.activeTab !== "map") return;
        destroyMapPickers();
        state.mainMapPicker = root.KijijiMapPicker.createMapPicker(host, {
          centerLat: draft.center_lat,
          centerLon: draft.center_lon,
          radiusMeters: draft.radius_meters,
          minZoom: preset.minZoom,
          defaultZoom: preset.defaultZoom,
          maxZoom: preset.maxZoom,
          zoom: preset.defaultZoom,
          tileProxyEnabled: draft.tile_proxy_enabled,
          allowPick: perms.canWriteMap,
          pickMode: "center",
          pins: getMapPins(),
          onPickLocation(lat, lon) {
            draft.center_lat = lat;
            draft.center_lon = lon;
            const latEl = document.getElementById("map-center-lat");
            const lonEl = document.getElementById("map-center-lon");
            if (latEl) latEl.value = lat.toFixed(5);
            if (lonEl) lonEl.value = lon.toFixed(5);
            syncMapFromDraft(false);
          },
          onSelectPin(pin) {
            state.selectedMapPin = pin;
            const slot = document.getElementById("map-pin-detail-slot");
            if (slot) {
              slot.replaceChildren(renderSelectedPinCard(pin));
            }
          },
        });
      }, 0);

      return wrap;
    }

    function renderSelectedPinCard(pin) {
      const goMerchantsBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
        iconEl("market-stall", "icon-sm"),
        "Open in Merchants",
      ]);
      goMerchantsBtn.addEventListener("click", function () {
        state.merchantFilter = pin.verified ? "verified" : "osm";
        state.merchantSearch = pin.name;
        switchTab("merchants");
      });

      const closeBtn = el(
        "button",
        { type: "button", className: "btn btn-ghost btn-sm", "aria-label": "Dismiss selected pin" },
        iconEl("close", "icon-sm"),
      );
      closeBtn.addEventListener("click", function () {
        state.selectedMapPin = null;
        const slot = document.getElementById("map-pin-detail-slot");
        if (slot) slot.replaceChildren();
        if (state.mainMapPicker) state.mainMapPicker.setState({ selectedPinId: null });
      });

      return el("div", { className: "map-pin-detail" }, [
        el("div", null, [
          el("div", { className: "merchant-meta" }, [
            el("strong", { text: pin.name }),
            el("span", {
              className: pin.verified ? "pill pill-bitcoin" : "pill pill-neutral",
              text: pin.verified ? "Verified on Kijiji" : "OpenStreetMap \u00B7 No Account",
            }),
            el("span", { className: "pill pill-neutral", text: pin.category }),
          ]),
          el("div", {
            className: "field-hint mono",
            text:
              (pin.subtitle ? pin.subtitle + " \u00B7 " : "") +
              pin.lat.toFixed(5) +
              ", " +
              pin.lon.toFixed(5),
          }),
        ]),
        el("div", { className: "btn-row" }, [goMerchantsBtn, closeBtn]),
      ]);
    }

    // ==================== TAB 2: MERCHANTS ====================

    function openStorefrontForm(initial) {
      const cfg = state.mapConfig || {
        center_lat: DEFAULT_MAP_CENTER_LAT,
        center_lon: DEFAULT_MAP_CENTER_LON,
      };
      const data = initial || {};
      const hasCoords = typeof data.lat === "number" && Number.isFinite(data.lat) && typeof data.lon === "number" && Number.isFinite(data.lon);
      state.storefrontFormOpen = true;
      state.storefrontDraft = {
        shop_pubkey: data.shop_pubkey || "",
        shop_name: typeof data.raw_shop_name === "string" ? data.raw_shop_name : data.shop_name || "",
        shop_category: data.shop_category || "merchant",
        landmark_label: data.landmark_label || "",
        lat: hasCoords ? data.lat : Number(cfg.center_lat),
        lon: hasCoords ? data.lon : Number(cfg.center_lon),
        osm_node_id: data.osm_node_id ? String(data.osm_node_id) : "",
        publish_public_pin: data.has_storefront === false ? true : data.publish_public_pin !== false,
        editing: Boolean(data.shop_pubkey && data.has_storefront !== false),
      };
      render();
    }

    function renderStorefrontFormCard(perms) {
      if (!perms.canWriteMerchants || !state.storefrontFormOpen || !state.storefrontDraft) {
        return null;
      }
      const d = state.storefrontDraft;
      const verifiedMembers = getVerifiedMerchantMembers();
      const cfg = state.mapConfig || {
        center_lat: d.lat,
        center_lon: d.lon,
        radius_meters: 5000,
        tile_proxy_enabled: true,
      };
      const preset = root.KijijiMapPicker.getRadiusPreset(cfg.radius_meters || 5000);

      const card = el("section", { className: "card" });
      const closeBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, [
        iconEl("close", "icon-sm"),
        "Cancel",
      ]);
      closeBtn.addEventListener("click", function () {
        if (state.miniMapPicker) {
          state.miniMapPicker.destroy();
          state.miniMapPicker = null;
        }
        state.storefrontFormOpen = false;
        state.storefrontDraft = null;
        render();
      });

      card.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h2", { className: "card-title" }, [
              iconEl("location"),
              d.editing ? "Edit Verified Storefront Pin" : "Add Verified Storefront Pin",
            ]),
            el("p", {
              className: "card-subtitle",
              text: "Click on the map below or enter coordinates inside the community radius. Only active VerifiedMerchant members can hold storefront pins.",
            }),
          ]),
          closeBtn,
        ]),
      );

      const form = el("form", { className: "form-stack" });

      // Merchant selector dropdown + manual pubkey input
      const pubkeyInput = el("input", {
        id: "sf-pubkey",
        className: "input input-mono",
        type: "text",
        placeholder: "64-character hex pubkey of VerifiedMerchant",
        required: true,
        readonly: d.editing,
        value: d.shop_pubkey,
      });
      pubkeyInput.addEventListener("input", function () {
        d.shop_pubkey = pubkeyInput.value.trim();
      });

      if (!d.editing && verifiedMembers.length > 0) {
        const pickerSel = el("select", { id: "sf-member-select", className: "select" });
        pickerSel.appendChild(el("option", { value: "", text: "-- Pick a VerifiedMerchant from Roster --" }));
        for (let i = 0; i < verifiedMembers.length; i += 1) {
          const vm = verifiedMembers[i];
          const handleSuffix = vm.primary_handle ? " (@" + vm.primary_handle + ")" : "";
          pickerSel.appendChild(
            el("option", {
              value: vm.pubkey,
              selected: d.shop_pubkey === vm.pubkey,
              text: shortHex(vm.pubkey, 10, 8) + handleSuffix + (vm.has_storefront ? " \u00B7 has pin" : ""),
            }),
          );
        }
        pickerSel.addEventListener("change", function () {
          if (pickerSel.value) {
            d.shop_pubkey = pickerSel.value;
            pubkeyInput.value = pickerSel.value;
          }
        });
        form.appendChild(
          el("div", { className: "field" }, [
            el("label", { for: "sf-member-select", text: "Choose Verified Merchant Member" }),
            pickerSel,
          ]),
        );
      }

      const nameInput = el("input", {
        id: "sf-name",
        className: "input",
        type: "text",
        maxlength: "64",
        placeholder: "e.g. Mama Asha Bakery",
        required: true,
        value: d.shop_name,
      });
      nameInput.addEventListener("input", function () {
        d.shop_name = nameInput.value;
      });

      const catSelect = el("select", { id: "sf-category", className: "select" });
      let hasCurrentCat = false;
      for (let i = 0; i < SHOP_CATEGORIES.length; i += 1) {
        const c = SHOP_CATEGORIES[i];
        if (c.id === d.shop_category) hasCurrentCat = true;
        catSelect.appendChild(
          el("option", { value: c.id, selected: c.id === d.shop_category, text: c.label }),
        );
      }
      if (!hasCurrentCat && d.shop_category) {
        catSelect.appendChild(
          el("option", { value: d.shop_category, selected: true, text: d.shop_category }),
        );
      }
      catSelect.addEventListener("change", function () {
        d.shop_category = catSelect.value;
      });

      const landmarkInput = el("input", {
        id: "sf-landmark",
        className: "input",
        type: "text",
        maxlength: "96",
        placeholder: "e.g. Corner of Market St & Main Road",
        required: true,
        value: d.landmark_label,
      });
      landmarkInput.addEventListener("input", function () {
        d.landmark_label = landmarkInput.value;
      });

      const latInput = el("input", {
        id: "sf-lat",
        className: "input input-mono",
        type: "number",
        step: "0.00001",
        required: true,
        value: Number(d.lat).toFixed(5),
      });
      const lonInput = el("input", {
        id: "sf-lon",
        className: "input input-mono",
        type: "number",
        step: "0.00001",
        required: true,
        value: Number(d.lon).toFixed(5),
      });

      function updateMiniPin() {
        if (state.miniMapPicker) {
          state.miniMapPicker.setState({ pickedPin: { lat: d.lat, lon: d.lon } });
        }
      }
      latInput.addEventListener("input", function () {
        const v = Number.parseFloat(latInput.value);
        if (Number.isFinite(v)) {
          d.lat = v;
          updateMiniPin();
        }
      });
      lonInput.addEventListener("input", function () {
        const v = Number.parseFloat(lonInput.value);
        if (Number.isFinite(v)) {
          d.lon = v;
          updateMiniPin();
        }
      });

      const osmInput = el("input", {
        id: "sf-osm-id",
        className: "input input-mono",
        type: "number",
        min: "1",
        placeholder: "Optional OpenStreetMap Node ID (for merging)",
        value: d.osm_node_id,
      });
      osmInput.addEventListener("input", function () {
        d.osm_node_id = osmInput.value;
      });

      const pubCheck = el("input", {
        id: "sf-publish",
        type: "checkbox",
        checked: d.publish_public_pin,
      });
      pubCheck.addEventListener("change", function () {
        d.publish_public_pin = pubCheck.checked;
      });

      const miniMapHost = el("div", { id: "storefront-mini-map-host" });

      form.appendChild(
        el("div", { className: "form-grid-2" }, [
          el("div", { className: "field" }, [
            el("label", { for: "sf-pubkey", text: "Merchant Pubkey (64-hex)" }),
            pubkeyInput,
          ]),
          el("div", { className: "field" }, [
            el("label", { for: "sf-name", text: "Shop Name" }),
            nameInput,
          ]),
        ]),
      );

      form.appendChild(
        el("div", { className: "form-grid-3" }, [
          el("div", { className: "field" }, [
            el("label", { for: "sf-category", text: "Category" }),
            catSelect,
          ]),
          el("div", { className: "field" }, [
            el("label", { for: "sf-landmark", text: "Public Landmark / Street" }),
            landmarkInput,
          ]),
          el("div", { className: "field" }, [
            el("label", { for: "sf-osm-id", text: "OpenStreetMap Node ID (Optional)" }),
            osmInput,
          ]),
        ]),
      );

      form.appendChild(
        el("div", { className: "form-grid-2" }, [
          el("div", { className: "field" }, [
            el("label", { for: "sf-lat", text: "Storefront Latitude" }),
            latInput,
          ]),
          el("div", { className: "field" }, [
            el("label", { for: "sf-lon", text: "Storefront Longitude" }),
            lonInput,
          ]),
        ]),
      );

      form.appendChild(miniMapHost);

      form.appendChild(
        el("label", { className: "toggle-row", for: "sf-publish" }, [
          el("div", null, [
            el("div", { className: "toggle-title", text: "Publish Public Storefront Pin" }),
            el("div", {
              className: "toggle-desc",
              text: "Show this verified merchant on the community Local Bitcoin Map.",
            }),
          ]),
          pubCheck,
        ]),
      );

      const submitBtn = el(
        "button",
        { type: "submit", className: "btn btn-primary", disabled: state.storefrontSaving },
        [
          iconEl("check-circle", "icon-sm"),
          state.storefrontSaving ? "Saving Pin\u2026" : "Save Verified Storefront Pin",
        ],
      );

      form.addEventListener("submit", async function (evt) {
        evt.preventDefault();
        if (state.storefrontSaving) return;
        state.storefrontSaving = true;
        render();
        try {
          await api.putMerchantStorefront(d.shop_pubkey, {
            public_shop_lat_e5: Math.round(Number(d.lat) * 100000),
            public_shop_lon_e5: Math.round(Number(d.lon) * 100000),
            landmark_label: d.landmark_label,
            shop_name: d.shop_name,
            shop_category: d.shop_category,
            publish_public_pin: d.publish_public_pin,
            osm_node_id: d.osm_node_id,
          });
          showToast("Verified storefront pin saved", "positive");
          state.storefrontFormOpen = false;
          state.storefrontDraft = null;
          await loadMapAndMerchants();
        } catch (err) {
          showToast(err ? err.message : "Could not save storefront pin", "danger");
        } finally {
          state.storefrontSaving = false;
          render();
        }
      });

      form.appendChild(el("div", { className: "btn-row" }, [submitBtn]));
      card.appendChild(form);

      window.setTimeout(function () {
        const host = document.getElementById("storefront-mini-map-host");
        if (!host || !state.storefrontFormOpen) return;
        if (state.miniMapPicker) {
          state.miniMapPicker.destroy();
          state.miniMapPicker = null;
        }
        state.miniMapPicker = root.KijijiMapPicker.createMapPicker(host, {
          mini: true,
          centerLat: Number(cfg.center_lat || d.lat),
          centerLon: Number(cfg.center_lon || d.lon),
          radiusMeters: Number(cfg.radius_meters || 5000),
          minZoom: preset.minZoom,
          defaultZoom: preset.defaultZoom,
          maxZoom: preset.maxZoom,
          zoom: preset.defaultZoom,
          tileProxyEnabled: cfg.tile_proxy_enabled !== false,
          allowPick: true,
          pickMode: "storefront",
          pickedPin: { lat: d.lat, lon: d.lon },
          pins: getMapPins(),
          onPickLocation(lat, lon) {
            d.lat = lat;
            d.lon = lon;
            const l1 = document.getElementById("sf-lat");
            const l2 = document.getElementById("sf-lon");
            if (l1) l1.value = lat.toFixed(5);
            if (l2) l2.value = lon.toFixed(5);
          },
        });
      }, 0);

      return card;
    }

    function closeShopInviteModal() {
      if (state.shopInviteMapPicker) {
        state.shopInviteMapPicker.destroy();
        state.shopInviteMapPicker = null;
      }
      state.shopInviteModal = null;
      render();
    }

    function openShopInviteModal(osmMerchant) {
      const cfg = state.mapConfig || {
        center_lat: DEFAULT_MAP_CENTER_LAT,
        center_lon: DEFAULT_MAP_CENTER_LON,
      };
      const isOsm = Boolean(osmMerchant && osmMerchant.osm_node_id);
      const lat =
        isOsm && Number.isFinite(osmMerchant.lat) ? osmMerchant.lat : Number(cfg.center_lat);
      const lon =
        isOsm && Number.isFinite(osmMerchant.lon) ? osmMerchant.lon : Number(cfg.center_lon);
      state.shopInviteModal = {
        osm_node_id: isOsm ? osmMerchant.osm_node_id : null,
        shop_name: isOsm ? String(osmMerchant.name || "").slice(0, 64) : "",
        shop_category: isOsm ? String(osmMerchant.category || "merchant").toLowerCase().slice(0, 32) : "merchant",
        landmark_label: isOsm ? String(osmMerchant.neighborhood || osmMerchant.name || "").slice(0, 96) : "",
        lat,
        lon,
        ttl_hours: 24,
        saving: false,
        result: null,
        error: null,
      };
      render();
    }

    function renderShopInviteModal(perms) {
      const modal = state.shopInviteModal;
      if (!perms.canWriteMerchants || !modal) return null;

      const isOsm = modal.osm_node_id !== null && modal.osm_node_id !== undefined;
      const cfg = state.mapConfig || {
        center_lat: modal.lat,
        center_lon: modal.lon,
        radius_meters: 5000,
        tile_proxy_enabled: true,
      };
      const preset = root.KijijiMapPicker.getRadiusPreset(cfg.radius_meters || 5000);

      const backdrop = el("div", {
        className: "modal-backdrop",
        role: "dialog",
        "aria-modal": "true",
        "aria-label": isOsm ? "Create OpenStreetMap Shop Invite" : "Create New Shop Invite",
      });
      backdrop.addEventListener("click", function (evt) {
        if (evt.target === backdrop && !modal.saving) {
          closeShopInviteModal();
        }
      });

      const dialog = el("div", { className: "modal-dialog" });
      const closeBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, [
        iconEl("close", "icon-sm"),
        "Close",
      ]);
      closeBtn.addEventListener("click", function () {
        if (!modal.saving) closeShopInviteModal();
      });

      dialog.appendChild(
        el("div", { className: "modal-header" }, [
          el("div", null, [
            el("h2", { className: "card-title" }, [
              iconEl("qr-code"),
              isOsm
                ? "Create Shop Invite (OSM #" + String(modal.osm_node_id) + ")"
                : "Create New Shop-Linked Invite",
            ]),
            el("p", {
              className: "card-subtitle",
              text: isOsm
                ? "Mint a single-use VerifiedMerchant invite pre-bound to this OpenStreetMap shop."
                : "Mint a single-use VerifiedMerchant invite with a pre-confirmed storefront map pin.",
            }),
          ]),
          closeBtn,
        ]),
      );

      if (modal.error) {
        dialog.appendChild(
          el("div", { className: "banner banner-danger", role: "alert" }, [
            iconEl("alert-circle", "icon-sm icon-danger"),
            el("span", { text: modal.error }),
          ]),
        );
      }

      if (modal.result) {
        const res = modal.result;
        dialog.appendChild(
          el("div", { className: "banner banner-positive", role: "status" }, [
            iconEl("check-circle", "icon-sm icon-positive"),
            el("span", {
              text: isOsm
                ? "Single-use invite: when the real owner scans this, they become VerifiedMerchant and automatically replace this OpenStreetMap pin!"
                : "Single-use invite: when the real owner scans this, they become VerifiedMerchant and automatically publish this verified storefront pin!",
            }),
          ]),
        );

        const qrWrap = [];
        if (res.invite_uri && res.invite_uri.length <= 213) {
          const qrCanvas = el("canvas", {
            className: "qr-canvas",
            "aria-label": "Shop-linked invite QR code",
          });
          try {
            root.KijijiQr.renderToCanvas(qrCanvas, res.invite_uri, {
              pixelSize: 220,
              quietZone: 4,
              darkColor: "#1E1512",
              lightColor: "#FFFFFF",
            });
            qrWrap.push(el("div", { className: "qr-canvas-frame" }, qrCanvas));
          } catch {
            // Gracefully omit QR if URI exceeds V10 capacity
          }
        }

        const copyCodeBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
          iconEl("copy", "icon-sm"),
          "Copy Code",
        ]);
        copyCodeBtn.addEventListener("click", function () {
          copyText(res.invite_code || "", "Shop invite code");
        });

        const copyUriBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
          iconEl("copy", "icon-sm"),
          "Copy Invite URI",
        ]);
        copyUriBtn.addEventListener("click", function () {
          copyText(res.invite_uri || "", "Shop invite URI");
        });

        dialog.appendChild(
          el("div", { className: "invite-result" }, [
            ...qrWrap,
            el("div", { className: "invite-result-details" }, [
              el("div", {
                className: "toggle-title",
                text:
                  String(res.shop_name || modal.shop_name) +
                  (res.osm_node_id ? " (OSM #" + String(res.osm_node_id) + ")" : "") +
                  " \u00B7 Single-Use (1/1)",
              }),
              el("div", {
                className: "field-hint",
                text: "Expires " + formatUnixTime(res.expires_at_unix),
              }),
              el("div", { className: "code-copy-row" }, [
                el("span", { className: "code-copy-text", text: String(res.invite_code || "") }),
                copyCodeBtn,
              ]),
              el("div", { className: "code-copy-row" }, [
                el("span", { className: "code-copy-text", text: String(res.invite_uri || "") }),
                copyUriBtn,
              ]),
            ]),
          ]),
        );

        const doneBtn = el("button", { type: "button", className: "btn btn-primary" }, [
          iconEl("check-circle", "icon-sm"),
          "Done",
        ]);
        doneBtn.addEventListener("click", closeShopInviteModal);
        dialog.appendChild(el("div", { className: "btn-row" }, [doneBtn]));
        backdrop.appendChild(dialog);
        return backdrop;
      }

      const form = el("form", { className: "form-stack" });

      if (isOsm) {
        form.appendChild(
          el("div", { className: "banner banner-info" }, [
            iconEl("globe", "icon-sm"),
            el("span", {
              text:
                "Bound to OpenStreetMap #" +
                String(modal.osm_node_id) +
                ". Single-use invite: when the real owner scans this, they become VerifiedMerchant and automatically replace this OpenStreetMap pin.",
            }),
          ]),
        );
      }

      const shopNameInput = el("input", {
        id: "si-shop-name",
        className: "input",
        type: "text",
        maxlength: "64",
        required: true,
        placeholder: "e.g. Kimbo Coffee Roasters",
        value: modal.shop_name,
      });
      shopNameInput.addEventListener("input", function () {
        modal.shop_name = shopNameInput.value;
      });

      const catSelect = el("select", { id: "si-category", className: "select" });
      let hasCurrentCat = false;
      for (let i = 0; i < SHOP_CATEGORIES.length; i += 1) {
        const c = SHOP_CATEGORIES[i];
        if (c.id === modal.shop_category) hasCurrentCat = true;
        catSelect.appendChild(
          el("option", { value: c.id, selected: c.id === modal.shop_category, text: c.label }),
        );
      }
      if (!hasCurrentCat && modal.shop_category) {
        catSelect.appendChild(
          el("option", { value: modal.shop_category, selected: true, text: modal.shop_category }),
        );
      }
      catSelect.addEventListener("change", function () {
        modal.shop_category = catSelect.value;
      });

      const landmarkInput = el("input", {
        id: "si-landmark",
        className: "input",
        type: "text",
        maxlength: "96",
        required: true,
        placeholder: "e.g. Main Market Street, near Bus Stage",
        value: modal.landmark_label,
      });
      landmarkInput.addEventListener("input", function () {
        modal.landmark_label = landmarkInput.value;
      });

      const ttlInput = el("input", {
        id: "si-ttl-hours",
        className: "input",
        type: "number",
        min: "1",
        max: "168",
        required: true,
        value: String(modal.ttl_hours),
      });
      ttlInput.addEventListener("input", function () {
        modal.ttl_hours = Math.min(168, Math.max(1, Number.parseInt(ttlInput.value, 10) || 24));
      });

      const latInput = el("input", {
        id: "si-lat",
        className: "input input-mono",
        type: "number",
        step: "0.00001",
        required: true,
        value: Number(modal.lat).toFixed(5),
      });
      const lonInput = el("input", {
        id: "si-lon",
        className: "input input-mono",
        type: "number",
        step: "0.00001",
        required: true,
        value: Number(modal.lon).toFixed(5),
      });

      function syncInviteMiniPin() {
        if (state.shopInviteMapPicker) {
          state.shopInviteMapPicker.setState({ pickedPin: { lat: modal.lat, lon: modal.lon } });
        }
      }
      latInput.addEventListener("input", function () {
        const v = Number.parseFloat(latInput.value);
        if (Number.isFinite(v)) {
          modal.lat = v;
          syncInviteMiniPin();
        }
      });
      lonInput.addEventListener("input", function () {
        const v = Number.parseFloat(lonInput.value);
        if (Number.isFinite(v)) {
          modal.lon = v;
          syncInviteMiniPin();
        }
      });

      form.appendChild(
        el("div", { className: "form-grid-2" }, [
          el("div", { className: "field" }, [el("label", { for: "si-shop-name", text: "Shop Name" }), shopNameInput]),
          el("div", { className: "field" }, [el("label", { for: "si-category", text: "Category" }), catSelect]),
        ]),
      );

      form.appendChild(
        el("div", { className: "form-grid-2" }, [
          el("div", { className: "field" }, [
            el("label", { for: "si-landmark", text: "Public Landmark / Street" }),
            landmarkInput,
          ]),
          el("div", { className: "field" }, [
            el("label", { for: "si-ttl-hours", text: "Invite Expiry (Hours, 1\u2013168)" }),
            ttlInput,
          ]),
        ]),
      );

      form.appendChild(
        el("div", { className: "form-grid-2" }, [
          el("div", { className: "field" }, [el("label", { for: "si-lat", text: "Public Pin Latitude" }), latInput]),
          el("div", { className: "field" }, [el("label", { for: "si-lon", text: "Public Pin Longitude" }), lonInput]),
        ]),
      );

      if (!isOsm) {
        form.appendChild(el("div", { id: "shop-invite-mini-map-host" }));
      }

      const submitBtn = el(
        "button",
        { type: "submit", className: "btn btn-primary", disabled: modal.saving },
        [
          iconEl("qr-code", "icon-sm"),
          modal.saving ? "Minting Single-Use Invite\u2026" : "Generate Single-Use Shop Invite",
        ],
      );
      const cancelBtn = el("button", { type: "button", className: "btn btn-ghost", text: "Cancel" });
      cancelBtn.addEventListener("click", function () {
        if (!modal.saving) closeShopInviteModal();
      });

      form.addEventListener("submit", async function (evt) {
        evt.preventDefault();
        if (modal.saving) return;
        modal.saving = true;
        modal.error = null;
        render();
        try {
          const ttlSec = Math.min(604800, Math.max(300, Math.trunc(Number(modal.ttl_hours || 24) * 3600)));
          const payload = {
            shop_name: modal.shop_name,
            shop_category: modal.shop_category,
            public_shop_lat_e5: Math.round(Number(modal.lat) * 100000),
            public_shop_lon_e5: Math.round(Number(modal.lon) * 100000),
            landmark_label: modal.landmark_label,
            ttl_seconds: ttlSec,
          };
          if (isOsm) {
            payload.osm_node_id = modal.osm_node_id;
          }
          const created = await api.createShopInvite(payload);
          modal.result = created;
          showToast("Single-use shop invite created", "positive");
          if (state.invitesLoaded) {
            api
              .getInvites()
              .then((res) => {
                state.invites = (Array.isArray(res && res.invites) ? res.invites : []).map(normalizeInvite);
              })
              .catch(() => {});
          }
        } catch (err) {
          modal.error = err ? err.message : "Could not create shop invite";
          showToast(modal.error, "danger");
        } finally {
          modal.saving = false;
          render();
        }
      });

      form.appendChild(el("div", { className: "btn-row" }, [submitBtn, cancelBtn]));
      dialog.appendChild(form);
      backdrop.appendChild(dialog);

      if (!isOsm) {
        window.setTimeout(function () {
          const host = document.getElementById("shop-invite-mini-map-host");
          if (!host || !state.shopInviteModal || state.shopInviteModal.result) return;
          if (state.shopInviteMapPicker) {
            state.shopInviteMapPicker.destroy();
            state.shopInviteMapPicker = null;
          }
          state.shopInviteMapPicker = root.KijijiMapPicker.createMapPicker(host, {
            mini: true,
            centerLat: Number(cfg.center_lat || modal.lat),
            centerLon: Number(cfg.center_lon || modal.lon),
            radiusMeters: Number(cfg.radius_meters || 5000),
            minZoom: preset.minZoom,
            defaultZoom: preset.defaultZoom,
            maxZoom: preset.maxZoom,
            zoom: preset.defaultZoom,
            tileProxyEnabled: cfg.tile_proxy_enabled !== false,
            allowPick: true,
            pickMode: "storefront",
            pickedPin: { lat: modal.lat, lon: modal.lon },
            pins: getMapPins(),
            onPickLocation(lat, lon) {
              modal.lat = lat;
              modal.lon = lon;
              const l1 = document.getElementById("si-lat");
              const l2 = document.getElementById("si-lon");
              if (l1) l1.value = lat.toFixed(5);
              if (l2) l2.value = lon.toFixed(5);
            },
          });
        }, 0);
      }

      return backdrop;
    }

    function closeClaimApproveModal() {
      if (state.claimApproveMapPicker) {
        state.claimApproveMapPicker.destroy();
        state.claimApproveMapPicker = null;
      }
      state.approvingClaim = null;
      render();
    }

    function openClaimApproveModal(claim) {
      const cfg = state.mapConfig || {
        center_lat: DEFAULT_MAP_CENTER_LAT,
        center_lon: DEFAULT_MAP_CENTER_LON,
      };
      const hasCoords = Number.isFinite(claim.lat) && Number.isFinite(claim.lon);
      state.rejectingClaimId = null;
      state.approvingClaim = {
        claim,
        isOsm: claim.osm_node_id !== null && claim.osm_node_id !== undefined,
        shop_name: claim.requested_shop_name,
        shop_category: claim.requested_category || "merchant",
        landmark_label: claim.requested_landmark,
        lat: hasCoords ? claim.lat : Number(cfg.center_lat),
        lon: hasCoords ? claim.lon : Number(cfg.center_lon),
        review_reason: "",
        error: null,
      };
      render();
    }

    function renderClaimApproveModal(perms) {
      const ac = state.approvingClaim;
      if (!perms.canWriteMerchants || !ac) return null;
      const claim = ac.claim;
      const cfg = state.mapConfig || {
        center_lat: ac.lat,
        center_lon: ac.lon,
        radius_meters: 5000,
        tile_proxy_enabled: true,
      };
      const preset = root.KijijiMapPicker.getRadiusPreset(cfg.radius_meters || 5000);

      const backdrop = el("div", {
        className: "modal-backdrop",
        role: "dialog",
        "aria-modal": "true",
        "aria-label": "Approve Merchant Verification Claim",
      });
      backdrop.addEventListener("click", function (evt) {
        if (evt.target === backdrop && !state.claimActionBusy) {
          closeClaimApproveModal();
        }
      });

      const dialog = el("div", { className: "modal-dialog" });
      const closeBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, [
        iconEl("close", "icon-sm"),
        "Cancel",
      ]);
      closeBtn.addEventListener("click", function () {
        if (!state.claimActionBusy) closeClaimApproveModal();
      });

      dialog.appendChild(
        el("div", { className: "modal-header" }, [
          el("div", null, [
            el("h2", { className: "card-title" }, [
              iconEl("verified", "icon-bitcoin"),
              ac.isOsm
                ? "Confirm Approval \u2014 OpenStreetMap #" + String(claim.osm_node_id)
                : "Confirm Pin & Approve New Shop",
            ]),
            el("p", {
              className: "card-subtitle",
              text:
                "Claimant " +
                shortHex(claim.claimant_pubkey, 10, 8) +
                (findMemberHandleByPubkey(claim.claimant_pubkey)
                  ? " (@" + findMemberHandleByPubkey(claim.claimant_pubkey) + ")"
                  : ""),
            }),
          ]),
          closeBtn,
        ]),
      );

      dialog.appendChild(
        el("div", { className: "banner banner-caution" }, [
          iconEl("checklist", "icon-sm"),
          el("span", {
            text: "Anti-Hijack Confirmation: Have you verified in person or via a trusted channel that this member truly owns this shop? Approving grants VerifiedMerchant and publishes their storefront pin.",
          }),
        ]),
      );

      if (ac.error) {
        dialog.appendChild(
          el("div", { className: "banner banner-danger", role: "alert" }, [
            iconEl("alert-circle", "icon-sm icon-danger"),
            el("span", { text: ac.error }),
          ]),
        );
      }

      const form = el("form", { className: "form-stack" });

      if (ac.isOsm) {
        form.appendChild(
          el("div", { className: "card card-compact" }, [
            el("div", { className: "toggle-title", text: claim.requested_shop_name }),
            el("div", {
              className: "merchant-detail-line",
              text:
                "Category: " +
                claim.requested_category +
                " \u00B7 Landmark: " +
                (claim.requested_landmark || "-"),
            }),
            el("div", {
              className: "merchant-detail-line mono",
              text:
                "Verified OSM Pin: " +
                (Number.isFinite(claim.lat) && Number.isFinite(claim.lon)
                  ? claim.lat.toFixed(5) + ", " + claim.lon.toFixed(5)
                  : "Authoritative OSM coordinates"),
            }),
          ]),
        );
      } else {
        const nameInput = el("input", {
          id: "ac-shop-name",
          className: "input",
          type: "text",
          maxlength: "64",
          required: true,
          value: ac.shop_name,
        });
        nameInput.addEventListener("input", function () {
          ac.shop_name = nameInput.value;
        });

        const catSel = el("select", { id: "ac-category", className: "select" });
        let foundCat = false;
        for (let i = 0; i < SHOP_CATEGORIES.length; i += 1) {
          const c = SHOP_CATEGORIES[i];
          if (c.id === ac.shop_category) foundCat = true;
          catSel.appendChild(el("option", { value: c.id, selected: c.id === ac.shop_category, text: c.label }));
        }
        if (!foundCat && ac.shop_category) {
          catSel.appendChild(el("option", { value: ac.shop_category, selected: true, text: ac.shop_category }));
        }
        catSel.addEventListener("change", function () {
          ac.shop_category = catSel.value;
        });

        const lmInput = el("input", {
          id: "ac-landmark",
          className: "input",
          type: "text",
          maxlength: "96",
          required: true,
          value: ac.landmark_label,
        });
        lmInput.addEventListener("input", function () {
          ac.landmark_label = lmInput.value;
        });

        const latIn = el("input", {
          id: "ac-lat",
          className: "input input-mono",
          type: "number",
          step: "0.00001",
          required: true,
          value: Number(ac.lat).toFixed(5),
        });
        const lonIn = el("input", {
          id: "ac-lon",
          className: "input input-mono",
          type: "number",
          step: "0.00001",
          required: true,
          value: Number(ac.lon).toFixed(5),
        });
        function syncApprovePin() {
          if (state.claimApproveMapPicker) {
            state.claimApproveMapPicker.setState({ pickedPin: { lat: ac.lat, lon: ac.lon } });
          }
        }
        latIn.addEventListener("input", function () {
          const v = Number.parseFloat(latIn.value);
          if (Number.isFinite(v)) {
            ac.lat = v;
            syncApprovePin();
          }
        });
        lonIn.addEventListener("input", function () {
          const v = Number.parseFloat(lonIn.value);
          if (Number.isFinite(v)) {
            ac.lon = v;
            syncApprovePin();
          }
        });

        form.appendChild(
          el("div", { className: "form-grid-2" }, [
            el("div", { className: "field" }, [el("label", { for: "ac-shop-name", text: "Shop Name" }), nameInput]),
            el("div", { className: "field" }, [el("label", { for: "ac-category", text: "Category" }), catSel]),
          ]),
        );
        form.appendChild(
          el("div", { className: "field" }, [
            el("label", { for: "ac-landmark", text: "Public Landmark / Street" }),
            lmInput,
          ]),
        );
        form.appendChild(
          el("div", { className: "form-grid-2" }, [
            el("div", { className: "field" }, [el("label", { for: "ac-lat", text: "Confirmed Pin Latitude" }), latIn]),
            el("div", { className: "field" }, [el("label", { for: "ac-lon", text: "Confirmed Pin Longitude" }), lonIn]),
          ]),
        );
        form.appendChild(el("div", { id: "claim-approve-mini-map-host" }));
      }

      const noteIn = el("input", {
        id: "ac-review-reason",
        className: "input",
        type: "text",
        maxlength: "280",
        placeholder: "Optional steward approval note (e.g. Verified in person at shop)",
        value: ac.review_reason,
      });
      noteIn.addEventListener("input", function () {
        ac.review_reason = noteIn.value;
      });
      form.appendChild(
        el("div", { className: "field" }, [
          el("label", { for: "ac-review-reason", text: "Review Note (Optional)" }),
          noteIn,
        ]),
      );

      const confirmBtn = el(
        "button",
        { type: "submit", className: "btn btn-primary", disabled: state.claimActionBusy },
        [
          iconEl("check-circle", "icon-sm"),
          state.claimActionBusy ? "Approving\u2026" : "Confirm & Approve Verified Merchant",
        ],
      );
      const cancelBtn = el("button", { type: "button", className: "btn btn-ghost", text: "Cancel" });
      cancelBtn.addEventListener("click", function () {
        if (!state.claimActionBusy) closeClaimApproveModal();
      });

      form.addEventListener("submit", async function (evt) {
        evt.preventDefault();
        if (state.claimActionBusy) return;
        state.claimActionBusy = true;
        ac.error = null;
        render();
        try {
          const payload = {};
          if (!ac.isOsm) {
            payload.public_shop_lat_e5 = Math.round(Number(ac.lat) * 100000);
            payload.public_shop_lon_e5 = Math.round(Number(ac.lon) * 100000);
            payload.shop_name = ac.shop_name;
            payload.shop_category = ac.shop_category;
            payload.landmark_label = ac.landmark_label;
          }
          if (ac.review_reason && ac.review_reason.trim()) {
            payload.review_reason = ac.review_reason.trim();
          }
          const res = await api.approveMerchantClaim(claim.claim_id, payload);
          const competing = Number(res && res.competing_rejected_count) || 0;
          showToast(
            "Approved " +
              (ac.shop_name || claim.requested_shop_name) +
              (competing > 0 ? " (" + String(competing) + " competing claim(s) auto-rejected)" : ""),
            "positive",
          );
          if (state.claimApproveMapPicker) {
            state.claimApproveMapPicker.destroy();
            state.claimApproveMapPicker = null;
          }
          state.approvingClaim = null;
          const refreshJobs = [loadMapAndMerchants()];
          if (perms.canViewMembers) {
            refreshJobs.push(loadMembersAndInvites());
          }
          await Promise.all(refreshJobs);
        } catch (err) {
          ac.error = err ? err.message : "Could not approve merchant claim";
          showToast(ac.error, "danger");
        } finally {
          state.claimActionBusy = false;
          render();
        }
      });

      form.appendChild(el("div", { className: "btn-row" }, [confirmBtn, cancelBtn]));
      dialog.appendChild(form);
      backdrop.appendChild(dialog);

      if (!ac.isOsm) {
        window.setTimeout(function () {
          const host = document.getElementById("claim-approve-mini-map-host");
          if (!host || !state.approvingClaim) return;
          if (state.claimApproveMapPicker) {
            state.claimApproveMapPicker.destroy();
            state.claimApproveMapPicker = null;
          }
          state.claimApproveMapPicker = root.KijijiMapPicker.createMapPicker(host, {
            mini: true,
            centerLat: Number(cfg.center_lat || ac.lat),
            centerLon: Number(cfg.center_lon || ac.lon),
            radiusMeters: Number(cfg.radius_meters || 5000),
            minZoom: preset.minZoom,
            defaultZoom: preset.defaultZoom,
            maxZoom: preset.maxZoom,
            zoom: preset.defaultZoom,
            tileProxyEnabled: cfg.tile_proxy_enabled !== false,
            allowPick: true,
            pickMode: "storefront",
            pickedPin: { lat: ac.lat, lon: ac.lon },
            pins: getMapPins(),
            onPickLocation(lat, lon) {
              ac.lat = lat;
              ac.lon = lon;
              const l1 = document.getElementById("ac-lat");
              const l2 = document.getElementById("ac-lon");
              if (l1) l1.value = lat.toFixed(5);
              if (l2) l2.value = lon.toFixed(5);
            },
          });
        }, 0);
      }

      return backdrop;
    }

    function renderVerificationQueueSection(perms) {
      if (!perms.canWriteMerchants) return null;

      const pendingClaims = state.merchantClaims.filter((c) => c.status === "pending");
      const reviewedClaims = state.merchantClaims.filter((c) => c.status !== "pending");

      const section = el("section", { className: "card" });
      const refreshBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
        iconEl("refresh", "icon-sm"),
        "Refresh Queue",
      ]);
      refreshBtn.addEventListener("click", function () {
        loadMerchantClaims(false).then(render);
      });

      const headerBadges = [
        el("span", {
          className: pendingClaims.length > 0 ? "pill pill-gold" : "pill pill-neutral",
          text: "Pending Claims: " + String(pendingClaims.length),
        }),
        refreshBtn,
      ];

      section.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h2", { className: "card-title" }, [iconEl("checklist"), "Merchant Verification Queue"]),
            el("p", {
              className: "card-subtitle",
              text: "Review member-submitted merchant claims before granting VerifiedMerchant badges or linking OpenStreetMap shops.",
            }),
          ]),
          el("div", { className: "btn-row" }, headerBadges),
        ]),
      );

      // Anti-Hijack Safety Checklist Reminder
      section.appendChild(
        el("div", { className: "banner banner-caution" }, [
          iconEl("warning", "icon-sm"),
          el("div", null, [
            el("strong", { text: "Anti-Hijack Safety Checklist: " }),
            el("span", {
              text: "Verify in person or via a trusted channel that this member truly owns this shop before approving.",
            }),
          ]),
        ]),
      );

      if (pendingClaims.length === 0) {
        section.appendChild(
          el("div", { className: "empty-state" }, [
            iconEl("check-circle", "icon-xl icon-positive"),
            el("p", { text: "No pending merchant verification claims right now." }),
          ]),
        );
      } else {
        const grid = el("div", { className: "claim-grid" });
        for (let i = 0; i < pendingClaims.length; i += 1) {
          const c = pendingClaims[i];
          const isOsm = c.osm_node_id !== null && c.osm_node_id !== undefined;
          const handle = findMemberHandleByPubkey(c.claimant_pubkey);
          const card = el("article", { className: "claim-card claim-card-pending" });

          card.appendChild(
            el("div", { className: "merchant-head" }, [
              el("h4", { className: "merchant-name", text: c.requested_shop_name || "Unnamed Shop" }),
              isOsm
                ? el("span", { className: "pill pill-positive" }, [
                    iconEl("globe", "icon-sm icon-positive"),
                    "OpenStreetMap #" + String(c.osm_node_id),
                  ])
                : el("span", { className: "pill pill-gold" }, [iconEl("market-stall", "icon-sm"), "New Shop"]),
            ]),
          );

          const copyClaimantBtn = el(
            "button",
            { type: "button", className: "btn btn-ghost btn-sm mono", title: "Copy claimant pubkey" },
            [
              iconEl("copy", "icon-sm"),
              shortHex(c.claimant_pubkey, 8, 6) + (handle ? " (@" + handle + ")" : ""),
            ],
          );
          copyClaimantBtn.addEventListener("click", function () {
            copyText(c.claimant_pubkey, "Claimant pubkey");
          });

          card.appendChild(
            el("div", { className: "merchant-meta" }, [
              el("span", { className: "pill pill-neutral", text: c.requested_category }),
              copyClaimantBtn,
            ]),
          );

          if (c.requested_landmark) {
            card.appendChild(
              el("div", { className: "merchant-detail-line" }, [
                iconEl("location", "icon-sm"),
                c.requested_landmark,
              ]),
            );
          }

          if (Number.isFinite(c.lat) && Number.isFinite(c.lon)) {
            card.appendChild(
              el("div", {
                className: "merchant-detail-line mono",
                text: "Coords: " + c.lat.toFixed(5) + ", " + c.lon.toFixed(5) + " \u00B7 Submitted " + formatUnixTime(c.created_at_unix),
              }),
            );
          } else {
            card.appendChild(
              el("div", {
                className: "merchant-detail-line",
                text: "Pin not set yet (Steward confirms on approve) \u00B7 Submitted " + formatUnixTime(c.created_at_unix),
              }),
            );
          }

          // Private steward_note box (strictly textContent, never public)
          card.appendChild(
            el("div", { className: "steward-note-box" }, [
              el("div", { className: "steward-note-label" }, [
                iconEl("shield", "icon-sm"),
                "Private note for Stewards only",
              ]),
              c.steward_note
                ? el("div", { className: "steward-note-text", text: c.steward_note })
                : el("div", { className: "steward-note-empty", text: "No private verification note provided." }),
            ]),
          );

          const approveBtn = el("button", { type: "button", className: "btn btn-primary btn-sm" }, [
            iconEl("check-circle", "icon-sm"),
            isOsm ? "Approve OSM Claim" : "Set Pin & Approve",
          ]);
          approveBtn.addEventListener("click", function () {
            openClaimApproveModal(c);
          });

          const isRejecting = state.rejectingClaimId === c.claim_id;
          const rejectBtn = el("button", { type: "button", className: "btn btn-danger btn-sm" }, [
            iconEl("block", "icon-sm icon-danger"),
            "Reject",
          ]);
          rejectBtn.addEventListener("click", function () {
            if (isRejecting) {
              state.rejectingClaimId = null;
              state.rejectReasonDraft = "";
            } else {
              state.rejectingClaimId = c.claim_id;
              state.rejectReasonDraft = "";
            }
            render();
          });

          card.appendChild(el("div", { className: "btn-row" }, [approveBtn, rejectBtn]));

          if (isRejecting) {
            const reasonIn = el("input", {
              className: "input",
              type: "text",
              maxlength: "280",
              placeholder: "Short reason required (e.g. Could not verify ownership in person)",
              value: state.rejectReasonDraft,
            });
            reasonIn.addEventListener("input", function () {
              state.rejectReasonDraft = reasonIn.value;
            });

            const confirmRejectBtn = el(
              "button",
              { type: "button", className: "btn btn-danger-solid btn-sm", disabled: state.claimActionBusy },
              [
                iconEl("block", "icon-sm icon-on-dark"),
                state.claimActionBusy ? "Rejecting\u2026" : "Confirm Reject",
              ],
            );
            confirmRejectBtn.addEventListener("click", async function () {
              const reason = String(state.rejectReasonDraft || "").trim();
              if (!reason) {
                showToast("Enter a short rejection reason first", "danger");
                return;
              }
              state.claimActionBusy = true;
              render();
              try {
                await api.rejectMerchantClaim(c.claim_id, reason);
                state.rejectingClaimId = null;
                state.rejectReasonDraft = "";
                showToast("Rejected claim for " + c.requested_shop_name, "positive");
                await loadMerchantClaims(false);
              } catch (err) {
                showToast(err ? err.message : "Could not reject claim", "danger");
              } finally {
                state.claimActionBusy = false;
                render();
              }
            });

            const cancelRejectBtn = el("button", {
              type: "button",
              className: "btn btn-ghost btn-sm",
              text: "Cancel",
            });
            cancelRejectBtn.addEventListener("click", function () {
              state.rejectingClaimId = null;
              state.rejectReasonDraft = "";
              render();
            });

            card.appendChild(
              el("div", { className: "inline-drawer" }, [
                el("div", { className: "toggle-title", text: "Reject Claim" }),
                reasonIn,
                el("div", { className: "btn-row" }, [confirmRejectBtn, cancelRejectBtn]),
              ]),
            );
          }

          grid.appendChild(card);
        }
        section.appendChild(grid);
      }

      // Collapsible Recently Reviewed history
      if (reviewedClaims.length > 0) {
        section.appendChild(el("hr", { className: "divider" }));
        const toggleHistBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, [
          iconEl("history", "icon-sm"),
          (state.claimsShowHistory ? "Hide " : "Show ") +
            "Recently Reviewed Claims (" +
            String(reviewedClaims.length) +
            ")",
        ]);
        toggleHistBtn.addEventListener("click", function () {
          state.claimsShowHistory = !state.claimsShowHistory;
          render();
        });
        section.appendChild(toggleHistBtn);

        if (state.claimsShowHistory) {
          const histGrid = el("div", { className: "claim-grid" });
          for (let i = 0; i < reviewedClaims.length; i += 1) {
            const c = reviewedClaims[i];
            const statusCls =
              c.status === "approved"
                ? "pill pill-positive"
                : c.status === "rejected"
                  ? "pill pill-danger"
                  : "pill pill-neutral";
            const cardCls =
              c.status === "approved"
                ? "claim-card claim-card-approved"
                : c.status === "rejected"
                  ? "claim-card claim-card-rejected"
                  : "claim-card claim-card-withdrawn";
            const histCard = el("article", { className: cardCls }, [
              el("div", { className: "merchant-head" }, [
                el("h4", { className: "merchant-name", text: c.requested_shop_name || "Shop Claim" }),
                el("span", { className: statusCls, text: c.status.charAt(0).toUpperCase() + c.status.slice(1) }),
              ]),
              el("div", { className: "merchant-meta" }, [
                el("span", { className: "pill pill-neutral mono", text: shortHex(c.claimant_pubkey, 8, 6) }),
                c.osm_node_id
                  ? el("span", { className: "pill pill-neutral mono", text: "OSM #" + String(c.osm_node_id) })
                  : el("span", { className: "pill pill-neutral", text: "New Shop" }),
              ]),
              c.review_reason
                ? el("div", { className: "merchant-detail-line", text: "Reason: " + c.review_reason })
                : null,
              el("div", {
                className: "field-hint",
                text:
                  "Updated " +
                  formatUnixTime(c.updated_at_unix) +
                  (c.reviewed_by_pubkey ? " \u00B7 Steward " + shortHex(c.reviewed_by_pubkey, 6, 4) : ""),
              }),
            ]);
            histGrid.appendChild(histCard);
          }
          section.appendChild(el("div", { className: "stack-md" }, histGrid));
        }
      }

      return section;
    }

    function renderMerchantsTab(perms) {
      const wrap = el("div", { className: "stack-lg" });

      if (!perms.canWriteMerchants) {
        wrap.appendChild(
          el("div", { className: "banner banner-info" }, [
            iconEl("shield", "icon-sm"),
            el("span", {
              text: "Read-only view. Only Owner or Board Admin roles can review claims, create shop invites, or edit merchant pins.",
            }),
          ]),
        );
      }

      // Sub-section A: Merchant Verification Queue (Owner / BoardAdmin)
      const queueSection = renderVerificationQueueSection(perms);
      if (queueSection) {
        wrap.appendChild(queueSection);
      }

      const query = state.merchantSearch.trim().toLowerCase();
      const filteredVerified = state.verifiedMerchants.filter(function (m) {
        if (!query) return true;
        return (
          m.shop_name.toLowerCase().includes(query) ||
          m.shop_category.toLowerCase().includes(query) ||
          m.landmark_label.toLowerCase().includes(query) ||
          m.shop_pubkey.toLowerCase().includes(query) ||
          (m.osm_node_id && String(m.osm_node_id).includes(query))
        );
      });
      const filteredOsm = state.osmExternalMerchants.filter(function (m) {
        if (!query) return true;
        return (
          m.name.toLowerCase().includes(query) ||
          m.category.toLowerCase().includes(query) ||
          m.neighborhood.toLowerCase().includes(query) ||
          (m.osm_node_id && String(m.osm_node_id).includes(query))
        );
      });

      // Toolbar
      const filterPills = el("div", { className: "pill-group" });
      const filters = [
        {
          id: "all",
          label: "All (" + String(state.verifiedMerchants.length + state.osmExternalMerchants.length) + ")",
        },
        {
          id: "verified",
          label: "Verified on Kijiji (" + String(state.verifiedMerchants.length) + ")",
        },
        {
          id: "osm",
          label: "OpenStreetMap \u00B7 No Account (" + String(state.osmExternalMerchants.length) + ")",
        },
      ];
      for (let i = 0; i < filters.length; i += 1) {
        const f = filters[i];
        const btn = el(
          "button",
          {
            type: "button",
            className: state.merchantFilter === f.id ? "filter-pill is-active" : "filter-pill",
          },
          f.label,
        );
        btn.addEventListener("click", function () {
          state.merchantFilter = f.id;
          render();
        });
        filterPills.appendChild(btn);
      }

      const searchInput = el("input", {
        className: "input toolbar-search",
        type: "search",
        placeholder: "Search merchants by name, category, landmark, or OSM ID\u2026",
        value: state.merchantSearch,
      });
      searchInput.addEventListener("input", function () {
        state.merchantSearch = searchInput.value;
        render();
        const refocused = document.getElementById("merchant-search-input");
        if (refocused) {
          refocused.focus();
          refocused.setSelectionRange(refocused.value.length, refocused.value.length);
        }
      });
      searchInput.id = "merchant-search-input";

      const toolbarRight = [searchInput];
      if (perms.canWriteMerchants) {
        const newShopInviteBtn = el("button", { type: "button", className: "btn btn-espresso" }, [
          iconEl("qr-code", "icon-sm icon-on-dark"),
          "Create New Shop Invite",
        ]);
        newShopInviteBtn.addEventListener("click", function () {
          openShopInviteModal(null);
        });
        toolbarRight.push(newShopInviteBtn);

        const addBtn = el("button", { type: "button", className: "btn btn-primary" }, [
          iconEl("plus", "icon-sm"),
          "Add Verified Storefront Pin",
        ]);
        addBtn.addEventListener("click", function () {
          openStorefrontForm(null);
        });
        toolbarRight.push(addBtn);
      }

      wrap.appendChild(
        el("div", { className: "toolbar" }, [filterPills, el("div", { className: "btn-row" }, toolbarRight)]),
      );

      const formCard = renderStorefrontFormCard(perms);
      if (formCard) {
        wrap.appendChild(formCard);
      }

      // Verified on Kijiji section
      if (state.merchantFilter === "all" || state.merchantFilter === "verified") {
        wrap.appendChild(
          el("h3", { className: "section-heading" }, [
            iconEl("verified", "icon-bitcoin"),
            "Verified on Kijiji (" + String(filteredVerified.length) + ")",
          ]),
        );

        if (filteredVerified.length === 0) {
          wrap.appendChild(
            el("div", { className: "card empty-state" }, [
              iconEl("market-stall", "icon-xl"),
              el("p", { text: "No verified Kijiji merchant storefronts match this filter yet." }),
            ]),
          );
        } else {
          const grid = el("div", { className: "merchant-grid" });
          for (let i = 0; i < filteredVerified.length; i += 1) {
            const m = filteredVerified[i];
            const card = el("article", { className: "merchant-card merchant-card-verified" });

            card.appendChild(
              el("div", { className: "merchant-head" }, [
                el("h4", { className: "merchant-name", text: m.shop_name }),
                el("span", { className: "pill pill-bitcoin" }, [
                  iconEl("verified", "icon-sm icon-bitcoin"),
                  "Verified on Kijiji",
                ]),
              ]),
            );

            const badges = [el("span", { className: "pill pill-neutral", text: m.shop_category })];
            if (m.osm_node_id) {
              badges.push(
                el("span", { className: "pill pill-positive" }, [
                  iconEl("link", "icon-sm icon-positive"),
                  "OSM #" + String(m.osm_node_id),
                ]),
              );
            }
            if (!m.has_storefront) {
              badges.push(el("span", { className: "pill pill-neutral", text: "No Storefront Pin" }));
            } else if (!m.publish_public_pin) {
              badges.push(el("span", { className: "pill pill-neutral", text: "Pin Hidden" }));
            }
            card.appendChild(el("div", { className: "merchant-meta" }, badges));

            if (m.landmark_label) {
              card.appendChild(
                el("div", { className: "merchant-detail-line" }, [
                  iconEl("location", "icon-sm"),
                  m.landmark_label,
                ]),
              );
            }
            if (m.has_storefront && Number.isFinite(m.lat) && Number.isFinite(m.lon)) {
              card.appendChild(
                el("div", { className: "merchant-detail-line mono" }, [
                  "Coords: " + m.lat.toFixed(5) + ", " + m.lon.toFixed(5) + " \u00B7 " + shortHex(m.shop_pubkey, 8, 6),
                ]),
              );
            } else {
              card.appendChild(
                el("div", { className: "merchant-detail-line mono" }, [
                  "Pubkey: " + shortHex(m.shop_pubkey, 8, 6) + " \u00B7 No map pin set yet",
                ]),
              );
            }

            if (perms.canWriteMerchants) {
              if (!m.has_storefront) {
                const addPinBtn = el("button", { type: "button", className: "btn btn-primary btn-sm" }, [
                  iconEl("plus", "icon-sm"),
                  "Add Storefront Pin",
                ]);
                addPinBtn.addEventListener("click", function () {
                  openStorefrontForm(m);
                });
                card.appendChild(el("div", { className: "btn-row" }, [addPinBtn]));
              } else {
                const editBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
                  iconEl("edit", "icon-sm"),
                  "Edit Pin",
                ]);
                editBtn.addEventListener("click", function () {
                  openStorefrontForm(m);
                });

                const isConfirming = state.confirmDeleteMerchant === m.shop_pubkey;
                const delBtn = el(
                  "button",
                  {
                    type: "button",
                    className: isConfirming ? "btn btn-danger-solid btn-sm" : "btn btn-danger btn-sm",
                  },
                  [
                    iconEl("trash", isConfirming ? "icon-sm icon-on-dark" : "icon-sm icon-danger"),
                    isConfirming ? "Confirm Remove" : "Remove Pin",
                  ],
                );
                delBtn.addEventListener("click", async function () {
                  if (!isConfirming) {
                    state.confirmDeleteMerchant = m.shop_pubkey;
                    render();
                    return;
                  }
                  try {
                    await api.deleteMerchantStorefront(m.shop_pubkey);
                    state.confirmDeleteMerchant = null;
                    showToast("Removed storefront pin for " + m.shop_name, "positive");
                    await loadMapAndMerchants();
                    render();
                  } catch (err) {
                    showToast(err ? err.message : "Failed to remove pin", "danger");
                  }
                });

                const actions = [editBtn, delBtn];
                if (isConfirming) {
                  const cancelDel = el("button", { type: "button", className: "btn btn-ghost btn-sm", text: "Keep" });
                  cancelDel.addEventListener("click", function () {
                    state.confirmDeleteMerchant = null;
                    render();
                  });
                  actions.push(cancelDel);
                }
                card.appendChild(el("div", { className: "btn-row" }, actions));
              }
            }
            grid.appendChild(card);
          }
          wrap.appendChild(grid);
        }
      }

      // OpenStreetMap External section
      if (state.merchantFilter === "all" || state.merchantFilter === "osm") {
        wrap.appendChild(
          el("h3", { className: "section-heading" }, [
            iconEl("globe"),
            "OpenStreetMap \u00B7 No Account (" + String(filteredOsm.length) + ")",
          ]),
        );

        if (filteredOsm.length === 0) {
          wrap.appendChild(
            el("div", { className: "card empty-state" }, [
              iconEl("globe", "icon-xl"),
              el("p", {
                text: "No unlinked OpenStreetMap Bitcoin shops in this view. Run Sync OpenStreetMap Now in Map & Location to refresh.",
              }),
            ]),
          );
        } else {
          const grid = el("div", { className: "merchant-grid" });
          const verifiedMembers = getVerifiedMerchantMembers();

          for (let i = 0; i < filteredOsm.length; i += 1) {
            const m = filteredOsm[i];
            const card = el("article", { className: "merchant-card merchant-card-osm" });

            const isLinked = Boolean(m.linked_to_merchant_pubkey);
            card.appendChild(
              el("div", { className: "merchant-head" }, [
                el("h4", { className: "merchant-name", text: m.name }),
                isLinked
                  ? el("span", { className: "pill pill-positive" }, [
                      iconEl("check-circle", "icon-sm icon-positive"),
                      "Linked to Kijiji",
                    ])
                  : el("span", { className: "pill pill-neutral" }, [
                      iconEl("globe", "icon-sm"),
                      "OpenStreetMap \u00B7 No Account",
                    ]),
              ]),
            );

            const badges = [el("span", { className: "pill pill-neutral", text: m.category })];
            if (m.accepts_lightning) {
              badges.push(
                el("span", { className: "pill pill-gold" }, [
                  iconEl("bolt", "icon-sm"),
                  "Lightning",
                ]),
              );
            }
            if (m.accepts_onchain) {
              badges.push(
                el("span", { className: "pill pill-bitcoin" }, [
                  iconEl("bitcoin", "icon-sm icon-bitcoin"),
                  "On-chain",
                ]),
              );
            }
            if (m.osm_node_id) {
              badges.push(el("span", { className: "pill pill-neutral mono", text: "OSM #" + String(m.osm_node_id) }));
            }
            card.appendChild(el("div", { className: "merchant-meta" }, badges));

            if (m.neighborhood) {
              card.appendChild(
                el("div", { className: "merchant-detail-line" }, [
                  iconEl("location", "icon-sm"),
                  m.neighborhood,
                ]),
              );
            }
            if (m.opening_hours) {
              card.appendChild(
                el("div", { className: "merchant-detail-line" }, [
                  iconEl("clock", "icon-sm"),
                  m.opening_hours,
                ]),
              );
            }
            if (Number.isFinite(m.lat) && Number.isFinite(m.lon)) {
              card.appendChild(
                el("div", {
                  className: "merchant-detail-line mono",
                  text: "Coords: " + m.lat.toFixed(5) + ", " + m.lon.toFixed(5),
                }),
              );
            }

            if (isLinked) {
              card.appendChild(
                el("div", { className: "merchant-detail-line mono" }, [
                  iconEl("link", "icon-sm icon-positive"),
                  "Linked to Kijiji merchant " + shortHex(m.linked_to_merchant_pubkey, 8, 6),
                ]),
              );
            } else if (perms.canWriteMerchants && m.osm_node_id) {
              const isLinking = state.linkingOsmId === m.osm_node_id;
              if (!isLinking) {
                const shopInviteBtn = el("button", { type: "button", className: "btn btn-primary btn-sm" }, [
                  iconEl("qr-code", "icon-sm"),
                  "Create Shop Invite",
                ]);
                shopInviteBtn.addEventListener("click", function () {
                  openShopInviteModal(m);
                });

                const linkBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
                  iconEl("link", "icon-sm"),
                  "Link to Existing Member",
                ]);
                linkBtn.addEventListener("click", function () {
                  state.linkingOsmId = m.osm_node_id;
                  state.linkingPubkey = verifiedMembers.length > 0 ? verifiedMembers[0].pubkey : "";
                  render();
                });
                card.appendChild(el("div", { className: "btn-row" }, [shopInviteBtn, linkBtn]));
              } else {
                const drawer = el("div", { className: "inline-drawer" });
                drawer.appendChild(
                  el("div", {
                    className: "toggle-title",
                    text: "Link OSM #" + String(m.osm_node_id) + " to a VerifiedMerchant",
                  }),
                );

                const pubInput = el("input", {
                  className: "input input-mono",
                  type: "text",
                  placeholder: "64-hex VerifiedMerchant pubkey",
                  value: state.linkingPubkey,
                });
                pubInput.addEventListener("input", function () {
                  state.linkingPubkey = pubInput.value.trim();
                });

                if (verifiedMembers.length > 0) {
                  const sel = el("select", { className: "select" });
                  for (let vIdx = 0; vIdx < verifiedMembers.length; vIdx += 1) {
                    const vm = verifiedMembers[vIdx];
                    const hLabel = vm.primary_handle ? " (@" + vm.primary_handle + ")" : "";
                    sel.appendChild(
                      el("option", {
                        value: vm.pubkey,
                        selected: state.linkingPubkey === vm.pubkey,
                        text: shortHex(vm.pubkey, 10, 8) + hLabel + (vm.has_storefront ? " \u00B7 existing pin" : ""),
                      }),
                    );
                  }
                  sel.addEventListener("change", function () {
                    state.linkingPubkey = sel.value;
                    pubInput.value = sel.value;
                  });
                  drawer.appendChild(sel);
                } else {
                  drawer.appendChild(
                    el("div", {
                      className: "field-hint",
                      text: "No VerifiedMerchant in roster yet, or paste a 64-hex pubkey below.",
                    }),
                  );
                }
                drawer.appendChild(pubInput);

                const saveLinkBtn = el(
                  "button",
                  {
                    type: "button",
                    className: "btn btn-primary btn-sm",
                    disabled: state.linkingSaving,
                  },
                  [
                    iconEl("check-circle", "icon-sm"),
                    state.linkingSaving ? "Linking\u2026" : "Save & Merge Pin",
                  ],
                );
                saveLinkBtn.addEventListener("click", async function () {
                  if (state.linkingSaving) return;
                  state.linkingSaving = true;
                  render();
                  try {
                    await api.putMerchantStorefront(state.linkingPubkey, {
                      public_shop_lat_e5: Math.round(m.lat * 100000),
                      public_shop_lon_e5: Math.round(m.lon * 100000),
                      landmark_label: m.neighborhood || m.name,
                      shop_name: m.name,
                      shop_category: m.category || "merchant",
                      publish_public_pin: true,
                      osm_node_id: m.osm_node_id,
                    });
                    state.linkingOsmId = null;
                    state.linkingPubkey = "";
                    showToast("Merged " + m.name + " into Verified on Kijiji", "positive");
                    await loadMapAndMerchants();
                  } catch (err) {
                    showToast(err ? err.message : "Could not link merchant", "danger");
                  } finally {
                    state.linkingSaving = false;
                    render();
                  }
                });

                const cancelLinkBtn = el("button", {
                  type: "button",
                  className: "btn btn-ghost btn-sm",
                  text: "Cancel",
                });
                cancelLinkBtn.addEventListener("click", function () {
                  state.linkingOsmId = null;
                  render();
                });

                drawer.appendChild(el("div", { className: "btn-row" }, [saveLinkBtn, cancelLinkBtn]));
                card.appendChild(drawer);
              }
            }

            grid.appendChild(card);
          }
          wrap.appendChild(grid);
        }
      }

      return wrap;
    }

    // ==================== TAB 3: MEMBERS & INVITES ====================

    function canBanMember(perms, member) {
      const targetRoles = Array.isArray(member.roles) ? member.roles.map(normalizeRoleId) : [];
      const targetIsOwner = targetRoles.includes("owner");
      const targetIsSteward = targetRoles.some(isStewardRole);
      if (state.me && member.pubkey === state.me.pubkey) return false;
      if (targetIsOwner) return false;
      if (perms.isOwner || perms.isBoardAdmin) return true;
      if (perms.isModerator) return !targetIsSteward;
      return false;
    }

    function canEditMemberRoles(perms, member) {
      const targetRoles = Array.isArray(member.roles) ? member.roles.map(normalizeRoleId) : [];
      if (perms.isOwner) return true;
      if (perms.isBoardAdmin) return !targetRoles.includes("owner");
      return false;
    }

    function renderMembersTab(perms) {
      const wrap = el("div", { className: "stack-lg" });

      if (perms.isModerator && !perms.isOwner && !perms.isBoardAdmin) {
        wrap.appendChild(
          el("div", { className: "banner banner-info" }, [
            iconEl("shield", "icon-sm"),
            el("span", {
              text: "Moderator permissions: you may ban or unban non-steward members. Role changes and invite codes require Owner or Board Admin.",
            }),
          ]),
        );
      }

      // Member Roster Card
      const rosterCard = el("section", { className: "card" });
      const refreshMembersBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
        iconEl("refresh", "icon-sm"),
        "Refresh",
      ]);
      refreshMembersBtn.addEventListener("click", function () {
        loadMembersAndInvites().then(render);
      });

      rosterCard.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h2", { className: "card-title" }, [
              iconEl("people"),
              "Community Members (" + String(state.members.length) + ")",
            ]),
            el("p", {
              className: "card-subtitle",
              text: "Live NIP-43 member roster. Role revocations and bans immediately sever active relay sessions.",
            }),
          ]),
          refreshMembersBtn,
        ]),
      );

      const memberSearchInput = el("input", {
        id: "member-search-input",
        className: "input toolbar-search",
        type: "search",
        placeholder: "Filter by pubkey or role\u2026",
        value: state.memberSearch,
      });
      memberSearchInput.addEventListener("input", function () {
        state.memberSearch = memberSearchInput.value;
        render();
        const f = document.getElementById("member-search-input");
        if (f) {
          f.focus();
          f.setSelectionRange(f.value.length, f.value.length);
        }
      });

      const statusPills = el("div", { className: "pill-group" });
      for (const sf of [
        { id: "all", label: "All" },
        { id: "active", label: "Active" },
        { id: "banned", label: "Banned" },
      ]) {
        const b = el(
          "button",
          {
            type: "button",
            className: state.memberStatusFilter === sf.id ? "filter-pill is-active" : "filter-pill",
          },
          sf.label,
        );
        b.addEventListener("click", function () {
          state.memberStatusFilter = sf.id;
          render();
        });
        statusPills.appendChild(b);
      }

      rosterCard.appendChild(el("div", { className: "toolbar" }, [statusPills, memberSearchInput]));

      const q = state.memberSearch.trim().toLowerCase();
      const visibleMembers = state.members.filter(function (m) {
        if (state.memberStatusFilter === "active" && m.is_banned) return false;
        if (state.memberStatusFilter === "banned" && !m.is_banned) return false;
        if (!q) return true;
        const rText = (Array.isArray(m.roles) ? m.roles : []).join(" ").toLowerCase();
        const hText = String(m.primary_handle || "").toLowerCase();
        return String(m.pubkey || "").toLowerCase().includes(q) || rText.includes(q) || hText.includes(q);
      });

      if (visibleMembers.length === 0) {
        rosterCard.appendChild(
          el("div", { className: "empty-state" }, [
            iconEl("people", "icon-xl"),
            el("p", { text: "No members match the current filter." }),
          ]),
        );
      } else {
        const tbody = el("tbody");
        for (let i = 0; i < visibleMembers.length; i += 1) {
          const m = visibleMembers[i];
          const normRoles = Array.isArray(m.roles) ? m.roles.map(normalizeRoleId) : [];

          const copyBtn = el(
            "button",
            { type: "button", className: "btn btn-ghost btn-sm mono", title: "Copy full pubkey" },
            [iconEl("copy", "icon-sm"), shortHex(m.pubkey, 8, 6)],
          );
          copyBtn.addEventListener("click", function () {
            copyText(m.pubkey, "Member pubkey");
          });

          const pubCellChildren = [el("div", { className: "pubkey-cell" }, copyBtn)];
          if (m.primary_handle) {
            pubCellChildren.push(
              el("div", { className: "field-hint", text: "@" + m.primary_handle }),
            );
          }
          if (m.has_storefront) {
            pubCellChildren.push(
              el("div", null, el("span", { className: "pill pill-bitcoin", text: "Has Storefront Pin" })),
            );
          }

          const rolesWrap = el(
            "div",
            { className: "merchant-meta" },
            normRoles.map((r) => el("span", { className: roleBadgeClass(r), text: roleLabel(r) })),
          );

          const actionBtns = [];
          if (canEditMemberRoles(perms, m)) {
            const editRoleBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
              iconEl("edit", "icon-sm"),
              "Roles",
            ]);
            editRoleBtn.addEventListener("click", function () {
              if (state.editingRolesPubkey === m.pubkey) {
                state.editingRolesPubkey = null;
              } else {
                state.editingRolesPubkey = m.pubkey;
                state.editingRolesDraft = new Set(normRoles);
                state.banningPubkey = null;
              }
              render();
            });
            actionBtns.push(editRoleBtn);
          }
          if (canBanMember(perms, m)) {
            const banBtn = el(
              "button",
              {
                type: "button",
                className: m.is_banned ? "btn btn-positive btn-sm" : "btn btn-danger btn-sm",
              },
              [
                iconEl(m.is_banned ? "check-circle" : "block", "icon-sm"),
                m.is_banned ? "Unban" : "Ban",
              ],
            );
            banBtn.addEventListener("click", function () {
              if (state.banningPubkey === m.pubkey) {
                state.banningPubkey = null;
              } else {
                state.banningPubkey = m.pubkey;
                state.banReasonDraft = "";
                state.editingRolesPubkey = null;
              }
              render();
            });
            actionBtns.push(banBtn);
          }

          tbody.appendChild(
            el("tr", null, [
              el("td", null, pubCellChildren),
              el("td", null, rolesWrap),
              el(
                "td",
                null,
                el("span", {
                  className: m.is_banned ? "pill pill-danger" : "pill pill-positive",
                  text: m.is_banned ? "Banned" : "Active",
                }),
              ),
              el("td", { className: "field-hint", text: formatUnixTime(m.admitted_at_unix) }),
              el("td", null, el("div", { className: "btn-row" }, actionBtns)),
            ]),
          );

          // Inline Role Editor Row
          if (state.editingRolesPubkey === m.pubkey) {
            const checkGrid = el("div", { className: "role-checkbox-grid" });
            for (let rIdx = 0; rIdx < ALL_ROLES.length; rIdx += 1) {
              const roleDef = ALL_ROLES[rIdx];
              const lockedOwner = roleDef.id === "owner" && !perms.isOwner;
              const cb = el("input", {
                type: "checkbox",
                checked: state.editingRolesDraft.has(roleDef.id),
                disabled: lockedOwner,
              });
              cb.addEventListener("change", function () {
                if (cb.checked) {
                  state.editingRolesDraft.add(roleDef.id);
                } else {
                  state.editingRolesDraft.delete(roleDef.id);
                }
              });
              checkGrid.appendChild(el("label", { className: "role-check-item" }, [cb, roleDef.label]));
            }

            const saveRolesBtn = el("button", { type: "button", className: "btn btn-primary btn-sm" }, [
              iconEl("check-circle", "icon-sm"),
              "Save Roles",
            ]);
            saveRolesBtn.addEventListener("click", async function () {
              const nextRoles = Array.from(state.editingRolesDraft);
              if (nextRoles.length === 0) {
                showToast("Select at least one role for this member", "danger");
                return;
              }
              try {
                await api.putMemberRoles(m.pubkey, nextRoles);
                state.editingRolesPubkey = null;
                showToast("Updated roles for " + shortHex(m.pubkey), "positive");
                await loadMembersAndInvites();
                render();
              } catch (err) {
                showToast(err ? err.message : "Could not update roles", "danger");
              }
            });

            const cancelRolesBtn = el("button", {
              type: "button",
              className: "btn btn-ghost btn-sm",
              text: "Cancel",
            });
            cancelRolesBtn.addEventListener("click", function () {
              state.editingRolesPubkey = null;
              render();
            });

            tbody.appendChild(
              el(
                "tr",
                null,
                el(
                  "td",
                  { colspan: "5" },
                  el("div", { className: "inline-drawer" }, [
                    el("div", { className: "toggle-title", text: "Edit Roles for " + shortHex(m.pubkey, 10, 8) }),
                    checkGrid,
                    el("div", { className: "btn-row" }, [saveRolesBtn, cancelRolesBtn]),
                  ]),
                ),
              ),
            );
          }

          // Inline Ban/Unban Row (NB-R2-03: maxlength 32 matching server 1..=32 reason code)
          if (state.banningPubkey === m.pubkey) {
            const targetBanned = !m.is_banned;
            const reasonInput = el("input", {
              className: "input",
              type: "text",
              maxlength: "32",
              placeholder: targetBanned
                ? "Short reason code (max 32 chars, e.g. spam_abuse)"
                : "Short reason code (max 32 chars, e.g. appeal_approved)",
              value: state.banReasonDraft,
            });
            reasonInput.addEventListener("input", function () {
              state.banReasonDraft = reasonInput.value;
            });

            const confirmBanBtn = el(
              "button",
              {
                type: "button",
                className: targetBanned ? "btn btn-danger-solid btn-sm" : "btn btn-positive btn-sm",
              },
              [
                iconEl(targetBanned ? "block" : "check-circle", targetBanned ? "icon-sm icon-on-dark" : "icon-sm"),
                targetBanned ? "Confirm Ban" : "Confirm Unban",
              ],
            );
            confirmBanBtn.addEventListener("click", async function () {
              try {
                await api.postMemberBan(m.pubkey, targetBanned, state.banReasonDraft || (targetBanned ? "steward_ban" : "steward_unban"));
                state.banningPubkey = null;
                state.banReasonDraft = "";
                showToast(
                  (targetBanned ? "Banned " : "Unbanned ") + shortHex(m.pubkey),
                  "positive",
                );
                await loadMembersAndInvites();
                render();
              } catch (err) {
                showToast(err ? err.message : "Could not update ban status", "danger");
              }
            });

            const cancelBanBtn = el("button", {
              type: "button",
              className: "btn btn-ghost btn-sm",
              text: "Cancel",
            });
            cancelBanBtn.addEventListener("click", function () {
              state.banningPubkey = null;
              render();
            });

            tbody.appendChild(
              el(
                "tr",
                null,
                el(
                  "td",
                  { colspan: "5" },
                  el("div", { className: "inline-drawer" }, [
                    el("div", {
                      className: "toggle-title",
                      text: (targetBanned ? "Ban Member " : "Restore Member ") + shortHex(m.pubkey, 10, 8),
                    }),
                    reasonInput,
                    el("div", { className: "btn-row" }, [confirmBanBtn, cancelBanBtn]),
                  ]),
                ),
              ),
            );
          }
        }

        rosterCard.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el("table", { className: "data-table" }, [
              el(
                "thead",
                null,
                el("tr", null, [
                  el("th", { text: "Member Pubkey" }),
                  el("th", { text: "Roles" }),
                  el("th", { text: "Status" }),
                  el("th", { text: "Admitted" }),
                  el("th", { text: "Actions" }),
                ]),
              ),
              tbody,
            ]),
          ),
        );
      }

      wrap.appendChild(rosterCard);

      // Invite Codes Section (Owner / BoardAdmin full; Moderator read-only list)
      if (perms.canViewInvites) {
        const inviteCard = el("section", { className: "card" });
        inviteCard.appendChild(
          el("div", { className: "card-header" }, [
            el("div", null, [
              el("h2", { className: "card-title" }, [iconEl("person-plus"), "Host Direct Invite Codes"]),
              el("p", {
                className: "card-subtitle",
                text: perms.canManageInvites
                  ? "Mint role-scoped NIP-43 invite codes for cohorts, merchants, or educators (max 7 days / 168 h)."
                  : "Read-only invite list. Creating or revoking invites requires Owner or Board Admin.",
              }),
            ]),
          ]),
        );

        if (perms.canManageInvites) {
          const invForm = el("form", { className: "form-stack" });

          const roleSel = el("select", { id: "inv-role", className: "select" });
          for (let i = 0; i < INVITE_ROLES.length; i += 1) {
            const ir = INVITE_ROLES[i];
            roleSel.appendChild(
              el("option", { value: ir.id, selected: state.inviteFormRole === ir.id, text: ir.label }),
            );
          }
          roleSel.addEventListener("change", function () {
            state.inviteFormRole = roleSel.value;
          });

          const maxUsesIn = el("input", {
            id: "inv-max-uses",
            className: "input",
            type: "number",
            min: "1",
            max: "100",
            value: String(state.inviteFormMaxUses),
          });
          maxUsesIn.addEventListener("input", function () {
            state.inviteFormMaxUses = Math.min(100, Math.max(1, Number.parseInt(maxUsesIn.value, 10) || 1));
          });

          const ttlIn = el("input", {
            id: "inv-ttl",
            className: "input",
            type: "number",
            min: "1",
            max: "168",
            value: String(Math.min(168, state.inviteFormTtlHours)),
          });
          ttlIn.addEventListener("input", function () {
            state.inviteFormTtlHours = Math.min(168, Math.max(1, Number.parseInt(ttlIn.value, 10) || 24));
          });

          invForm.appendChild(
            el("div", { className: "form-grid-3" }, [
              el("div", { className: "field" }, [el("label", { for: "inv-role", text: "Role" }), roleSel]),
              el("div", { className: "field" }, [el("label", { for: "inv-max-uses", text: "Max Uses" }), maxUsesIn]),
              el("div", { className: "field" }, [
                el("label", { for: "inv-ttl", text: "Valid For (Hours, max 168)" }),
                ttlIn,
              ]),
            ]),
          );

          const genBtn = el(
            "button",
            { type: "submit", className: "btn btn-primary", disabled: state.inviteCreating },
            [iconEl("plus", "icon-sm"), state.inviteCreating ? "Generating\u2026" : "Generate Invite Code"],
          );
          invForm.appendChild(el("div", { className: "btn-row" }, [genBtn]));

          invForm.addEventListener("submit", async function (evt) {
            evt.preventDefault();
            if (state.inviteCreating) return;
            state.inviteCreating = true;
            render();
            try {
              const created = await api.createInvite({
                role: state.inviteFormRole,
                max_uses: state.inviteFormMaxUses,
                ttl_hours: state.inviteFormTtlHours,
              });
              state.createdInvite = created;
              showToast("Invite code generated", "positive");
              await loadMembersAndInvites();
            } catch (err) {
              showToast(err ? err.message : "Could not create invite code", "danger");
            } finally {
              state.inviteCreating = false;
              render();
            }
          });

          inviteCard.appendChild(invForm);

          // Newly Created Invite Display
          if (state.createdInvite) {
            const ci = state.createdInvite;
            const copyCode = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
              iconEl("copy", "icon-sm"),
              "Copy Code",
            ]);
            copyCode.addEventListener("click", function () {
              copyText(ci.invite_code || "", "Invite code");
            });

            const copyUri = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
              iconEl("copy", "icon-sm"),
              "Copy Link",
            ]);
            copyUri.addEventListener("click", function () {
              copyText(ci.invite_uri || "", "Invite URI");
            });

            const qrNodes = [];
            if (ci.invite_uri && ci.invite_uri.length <= 210) {
              const qrCanvas = el("canvas", {
                className: "qr-canvas qr-canvas-sm",
                "aria-label": "Invite link QR code",
              });
              try {
                root.KijijiQr.renderToCanvas(qrCanvas, ci.invite_uri, {
                  pixelSize: 180,
                  quietZone: 4,
                });
                qrNodes.push(el("div", { className: "qr-canvas-frame" }, qrCanvas));
              } catch {
                // Long invite URI gracefully omits QR while preserving copyable text
              }
            }

            inviteCard.appendChild(
              el("div", { className: "invite-result" }, [
                ...qrNodes,
                el("div", { className: "invite-result-details" }, [
                  el("div", {
                    className: "toggle-title",
                    text:
                      "New Invite Created (" +
                      roleLabel(ci.role) +
                      " \u00B7 max " +
                      String(ci.max_uses) +
                      " use(s) \u00B7 expires " +
                      formatUnixTime(ci.expires_at_unix) +
                      ")",
                  }),
                  el("div", { className: "code-copy-row" }, [
                    el("span", { className: "code-copy-text", text: String(ci.invite_code || "") }),
                    copyCode,
                  ]),
                  el("div", { className: "code-copy-row" }, [
                    el("span", { className: "code-copy-text", text: String(ci.invite_uri || "") }),
                    copyUri,
                  ]),
                ]),
              ]),
            );
          }

          inviteCard.appendChild(el("hr", { className: "divider" }));
        }

        if (state.invites.length === 0) {
          inviteCard.appendChild(
            el("div", { className: "empty-state" }, [
              iconEl("person-plus", "icon-xl"),
              el("p", { text: "No active invite codes yet." }),
            ]),
          );
        } else {
          const invTbody = el("tbody");
          for (let i = 0; i < state.invites.length; i += 1) {
            const inv = state.invites[i];
            const hash = String(inv.code_sha256 || "");
            const used = Number(inv.used_count ?? inv.uses_count ?? inv.uses ?? 0);
            const maxUses = Number(inv.max_uses || 1);
            const isRevoked = Boolean(inv.revoked || inv.revoked_at_unix || inv.is_revoked);
            const isConfirming = state.confirmRevokeInvite === hash;

            const rowCells = [
              el("td", null, el("span", { className: roleBadgeClass(inv.role), text: roleLabel(inv.role) })),
              el("td", { className: "mono", text: String(used) + " / " + String(maxUses) }),
              el("td", { className: "mono", text: shortHex(hash, 10, 6) }),
              el("td", { className: "field-hint", text: formatUnixTime(inv.expires_at_unix) }),
              el(
                "td",
                null,
                el("span", {
                  className: isRevoked ? "pill pill-danger" : "pill pill-positive",
                  text: isRevoked ? "Revoked" : "Active",
                }),
              ),
            ];

            if (perms.canManageInvites) {
              const revokeBtn = el(
                "button",
                {
                  type: "button",
                  className: isConfirming ? "btn btn-danger-solid btn-sm" : "btn btn-danger btn-sm",
                  disabled: isRevoked || !hash,
                },
                [
                  iconEl("trash", isConfirming ? "icon-sm icon-on-dark" : "icon-sm icon-danger"),
                  isRevoked ? "Revoked" : isConfirming ? "Confirm Revoke" : "Revoke",
                ],
              );
              revokeBtn.addEventListener("click", async function () {
                if (!isConfirming) {
                  state.confirmRevokeInvite = hash;
                  render();
                  return;
                }
                try {
                  await api.deleteInvite(hash);
                  state.confirmRevokeInvite = null;
                  showToast("Invite code revoked", "positive");
                  await loadMembersAndInvites();
                  render();
                } catch (err) {
                  showToast(err ? err.message : "Could not revoke invite", "danger");
                }
              });
              rowCells.push(el("td", null, revokeBtn));
            }

            invTbody.appendChild(el("tr", null, rowCells));
          }

          const headCells = [
            el("th", { text: "Role" }),
            el("th", { text: "Uses" }),
            el("th", { text: "Code Hash" }),
            el("th", { text: "Expires" }),
            el("th", { text: "Status" }),
          ];
          if (perms.canManageInvites) {
            headCells.push(el("th", { text: "Action" }));
          }

          inviteCard.appendChild(
            el(
              "div",
              { className: "table-wrap" },
              el("table", { className: "data-table" }, [
                el("thead", null, el("tr", null, headCells)),
                invTbody,
              ]),
            ),
          );
        }

        wrap.appendChild(inviteCard);
      }

      return wrap;
    }

    // ==================== TAB 4: AUDIT LOG ====================

    function renderAuditTab() {
      const card = el("section", { className: "card" });
      const refreshBtn = el(
        "button",
        { type: "button", className: "btn btn-secondary btn-sm", disabled: state.auditLoading },
        [iconEl("refresh", "icon-sm"), state.auditLoading ? "Refreshing\u2026" : "Refresh"],
      );
      refreshBtn.addEventListener("click", loadAuditLog);

      card.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h2", { className: "card-title" }, [iconEl("history"), "Moderation & Admin Audit Log"]),
            el("p", {
              className: "card-subtitle",
              text: "Append-only SHA-256 hash-chained log of steward actions across this community relay.",
            }),
          ]),
          refreshBtn,
        ]),
      );

      if (state.auditEntries.length === 0) {
        card.appendChild(
          el("div", { className: "empty-state" }, [
            iconEl("history", "icon-xl"),
            el("p", { text: state.auditLoading ? "Loading audit entries\u2026" : "No audit entries recorded yet." }),
          ]),
        );
        return card;
      }

      const tbody = el("tbody");
      for (let i = 0; i < state.auditEntries.length; i += 1) {
        const entry = state.auditEntries[i];
        const copySteward = el(
          "button",
          { type: "button", className: "btn btn-ghost btn-sm mono", title: "Copy steward pubkey" },
          shortHex(entry.steward_pubkey, 8, 6),
        );
        copySteward.addEventListener("click", function () {
          copyText(entry.steward_pubkey || "", "Steward pubkey");
        });

        tbody.appendChild(
          el("tr", null, [
            el("td", { className: "mono", text: "#" + String(entry.seq) }),
            el("td", { className: "field-hint", text: formatUnixTime(entry.timestamp_unix) }),
            el("td", null, copySteward),
            el("td", null, el("span", { className: "pill pill-gold", text: String(entry.action || "") })),
            el("td", { className: "mono", text: shortHex(entry.target_ref || "-", 12, 8) }),
            el("td", { text: String(entry.reason_code || "-") }),
            el("td", {
              className: "mono",
              title: "entry=" + String(entry.entry_hash || "") + " prev=" + String(entry.prev_hash || ""),
              text: shortHex(entry.entry_hash || "", 10, 6),
            }),
          ]),
        );
      }

      card.appendChild(
        el(
          "div",
          { className: "table-wrap" },
          el("table", { className: "data-table" }, [
            el(
              "thead",
              null,
              el("tr", null, [
                el("th", { text: "Seq" }),
                el("th", { text: "Timestamp" }),
                el("th", { text: "Steward" }),
                el("th", { text: "Action" }),
                el("th", { text: "Target" }),
                el("th", { text: "Reason / Method" }),
                el("th", { text: "Chain Hash" }),
              ]),
            ),
            tbody,
          ]),
        ),
      );

      return card;
    }

    // ==================== TAB 5: CLASSROOM (ADR-0006 §13) ====================

    function canDirectNip07ClassroomSign() {
      const authMeta = api.getAuthMeta();
      const method = (state.me && state.me.auth_method) || authMeta.authMethod;
      return method === "nip07" && api.hasNip07Extension();
    }

    async function publishOrQueueClassroomDraft(builtDraft, kindLabel) {
      if (state.classroomPublishing) return false;
      state.classroomPublishing = true;
      render();
      try {
        if (canDirectNip07ClassroomSign()) {
          const signed = await api.signNostrEventNip07(builtDraft.event);
          await api.publishClassroomEvent(signed);
          showToast(kindLabel + " signed with NIP-07 and published!", "positive");
          await loadClassroom(false);
          return true;
        }
        await api.createClassroomSignRequest({
          kind: builtDraft.event.kind,
          tags: builtDraft.event.tags,
          content: builtDraft.event.content,
          summary_label: builtDraft.summary_label,
        });
        showToast("Sent to your Kijiji phone for signature (Workshop \u2192 Admin Dashboard Login)", "positive");
        await loadClassroom(false);
        return true;
      } catch (err) {
        showToast(err ? err.message : "Could not publish " + kindLabel.toLowerCase(), "danger");
        return false;
      } finally {
        state.classroomPublishing = false;
        render();
      }
    }

    async function cancelPendingSignReq(reqId) {
      try {
        await api.cancelClassroomSignRequest(reqId);
        showToast("Cancelled pending signature request", "positive");
        await loadClassroom(false);
        render();
      } catch (err) {
        showToast(err ? err.message : "Could not cancel signature request", "danger");
      }
    }

    function renderPendingSignBanner() {
      if (state.pendingSignRequests.length === 0) return null;

      const box = el("section", { className: "pending-sign-card", role: "status" });
      const refreshBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
        iconEl("refresh", "icon-sm"),
        "Check Now",
      ]);
      refreshBtn.addEventListener("click", function () {
        loadClassroom(false).then(render);
      });

      box.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h3", { className: "card-title" }, [
              iconEl("phone"),
              "Waiting for signature on your Kijiji phone (" + String(state.pendingSignRequests.length) + ")",
            ]),
            el("p", {
              className: "card-subtitle",
              text: "Open Workshop \u2192 Admin Dashboard Login on your Kijiji phone to review and sign with your own key. Auto-checking every 3 seconds\u2026",
            }),
          ]),
          refreshBtn,
        ]),
      );

      for (let i = 0; i < state.pendingSignRequests.length; i += 1) {
        const req = state.pendingSignRequests[i];
        const kindLabel = req.kind === 30004 ? "Course (30004)" : "Lesson (30023)";
        const cancelBtn = el("button", { type: "button", className: "btn btn-danger btn-sm" }, [
          iconEl("close", "icon-sm icon-danger"),
          "Cancel",
        ]);
        cancelBtn.addEventListener("click", function () {
          cancelPendingSignReq(req.req_id);
        });

        box.appendChild(
          el("div", { className: "pending-sign-item" }, [
            el("div", null, [
              el("div", { className: "merchant-meta" }, [
                el("span", { className: "pill pill-gold", text: kindLabel }),
                el("strong", { text: req.summary_label || req.d_slug }),
                el("span", { className: "pill pill-neutral mono", text: req.d_slug }),
              ]),
              el("div", {
                className: "field-hint mono",
                "data-sign-expires": String(req.expires_at_unix),
                text: "Expires in " + formatCountdownSeconds(req.expires_at_unix),
              }),
            ]),
            cancelBtn,
          ]),
        );
      }

      return box;
    }

    function ensureCoverDataUrl(sha256) {
      if (!HEX64_RE.test(sha256)) return Promise.resolve(null);
      if (state.coverPreviewCache.has(sha256)) {
        return Promise.resolve(state.coverPreviewCache.get(sha256));
      }
      if (state.coverPreviewFailed.has(sha256)) {
        return Promise.resolve(null);
      }
      if (state.coverPreviewInFlight.has(sha256)) {
        return state.coverPreviewInFlight.get(sha256);
      }
      const epoch = state.coverSessionEpoch;
      const job = api
        .fetchClassroomCoverDataUrl(sha256)
        .then(function (dataUrl) {
          state.coverPreviewInFlight.delete(sha256);
          if (epoch !== state.coverSessionEpoch) return null;
          if (isSafeImageDataUrl(dataUrl)) {
            if (state.coverPreviewCache.size >= 64) {
              const oldestKey = state.coverPreviewCache.keys().next().value;
              if (oldestKey) state.coverPreviewCache.delete(oldestKey);
            }
            state.coverPreviewCache.set(sha256, dataUrl);
            state.coverPreviewFailed.delete(sha256);
            return dataUrl;
          }
          state.coverPreviewFailed.add(sha256);
          return null;
        })
        .catch(function () {
          state.coverPreviewInFlight.delete(sha256);
          if (epoch === state.coverSessionEpoch) {
            state.coverPreviewFailed.add(sha256);
          }
          return null;
        });
      state.coverPreviewInFlight.set(sha256, job);
      return job;
    }

    function createSafeCoverImg(dataUrl, altText, className) {
      if (!isSafeImageDataUrl(dataUrl)) return null;
      const img = document.createElement("img");
      img.className = className;
      img.alt = String(altText || "Course cover preview");
      img.src = dataUrl;
      return img;
    }

    function loadCourseIntoEditor(course) {
      const parsedCover = parseBlossomCoverUrl(course.cover_image_url);
      const cachedPreview =
        parsedCover && state.coverPreviewCache.has(parsedCover.sha256)
          ? state.coverPreviewCache.get(parsedCover.sha256)
          : null;
      state.courseDraft = {
        editingSlug: course.d_slug,
        title: course.title,
        slug: course.d_slug,
        slugTouched: true,
        description: course.description,
        coverImageUrl: parsedCover ? parsedCover.url : null,
        coverPreviewDataUrl: cachedPreview,
        coverUploading: false,
        coverUploadedSuccess: false,
        coverError: null,
        coverUploadSeq: 0,
        allowedRoles: new Set(course.allowed_roles.length > 0 ? course.allowed_roles : ["neighbor"]),
        lessonRefs: course.lesson_refs.slice(),
      };
      state.classroomSubTab = "courses";
      render();
    }

    function loadLessonIntoEditor(lesson) {
      let attachQuiz = false;
      let passThresholdPct = 80;
      let questions = [makeBlankQuizQuestion(1)];
      if (lesson.quiz_json) {
        try {
          const parsed = JSON.parse(lesson.quiz_json);
          if (parsed && Array.isArray(parsed.questions) && parsed.questions.length > 0) {
            attachQuiz = true;
            passThresholdPct = Number(parsed.pass_threshold_pct) || 80;
            questions = parsed.questions.map((q, idx) => ({
              id: String(q.id || "q" + String(idx + 1)),
              prompt_plain_text: String(q.prompt_plain_text || ""),
              choices: Array.isArray(q.choices)
                ? q.choices.map((c, cIdx) => ({
                    id: String(c.id || String.fromCharCode(97 + cIdx)),
                    text_plain_text: String(c.text_plain_text || ""),
                  }))
                : [
                    { id: "a", text_plain_text: "" },
                    { id: "b", text_plain_text: "" },
                  ],
              correct_choice_id: String(q.correct_choice_id || "a"),
              explanation_plain_text: String(q.explanation_plain_text || ""),
            }));
          }
        } catch {
          // Keep clean blank quiz if existing JSON cannot be parsed
        }
      }
      state.lessonDraft = {
        editingSlug: lesson.d_slug,
        title: lesson.title,
        slug: lesson.d_slug,
        slugTouched: true,
        summary: lesson.summary,
        courseSlug: lesson.course_slug,
        duration: lesson.duration || "5 min",
        format: lesson.format || "Reading",
        content: lesson.content,
        attachQuiz,
        passThresholdPct,
        questions,
      };
      state.classroomSubTab = "lessons";
      render();
    }

    function renderClassroomCoursesPanel(perms) {
      const split = el("div", { className: "classroom-split" });

      // Left Panel: Published Courses List
      const listCard = el("section", { className: "card" });
      const newCourseBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
        iconEl("plus", "icon-sm"),
        "New Course",
      ]);
      newCourseBtn.addEventListener("click", function () {
        state.courseDraft = makeBlankCourseDraft();
        render();
      });

      listCard.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h3", { className: "card-title" }, [
              iconEl("graduation-cap"),
              "Published Courses (" + String(state.classroomCourses.length) + ")",
            ]),
            el("p", {
              className: "card-subtitle",
              text: "Nostr kind:30004 syllabi with per-course role gating.",
            }),
          ]),
          perms.canWriteClassroom ? newCourseBtn : null,
        ]),
      );

      if (state.classroomCourses.length === 0) {
        listCard.appendChild(
          el("div", { className: "empty-state" }, [
            iconEl("graduation-cap", "icon-xl"),
            el("p", { text: "No published courses yet. Build your first course on the right." }),
          ]),
        );
      } else {
        const list = el("div", { className: "classroom-list" });
        for (let i = 0; i < state.classroomCourses.length; i += 1) {
          const c = state.classroomCourses[i];
          const isEditing = state.courseDraft.editingSlug === c.d_slug;
          const card = el("article", { className: isEditing ? "course-card is-editing" : "course-card" });

          const editBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
            iconEl("edit", "icon-sm"),
            isEditing ? "Editing" : "Edit",
          ]);
          editBtn.addEventListener("click", function () {
            loadCourseIntoEditor(c);
          });

          const coverSha = extractBlossomCoverSha256(c.cover_image_url);
          const headLeftChildren = [];
          if (coverSha) {
            const thumbBox = el("div", { className: "course-card-thumb" });
            const cachedThumb = state.coverPreviewCache.get(coverSha);
            if (isSafeImageDataUrl(cachedThumb)) {
              thumbBox.appendChild(createSafeCoverImg(cachedThumb, c.title + " cover", "course-card-thumb-img"));
            } else {
              thumbBox.appendChild(iconEl("graduation-cap", "icon-sm"));
              const epoch = state.coverSessionEpoch;
              ensureCoverDataUrl(coverSha).then(function (dataUrl) {
                if (!thumbBox.isConnected || epoch !== state.coverSessionEpoch) return;
                const img = createSafeCoverImg(dataUrl, c.title + " cover", "course-card-thumb-img");
                if (img) {
                  thumbBox.replaceChildren(img);
                }
              });
            }
            headLeftChildren.push(thumbBox);
          }
          headLeftChildren.push(
            el("div", { className: "course-card-head-text" }, [
              el("h4", { className: "merchant-name", text: c.title }),
              el("div", { className: "field-hint mono", text: "d:" + c.d_slug }),
            ]),
          );

          card.appendChild(
            el("div", { className: "merchant-head" }, [
              el("div", { className: "course-card-head-main" }, headLeftChildren),
              perms.canWriteClassroom ? editBtn : null,
            ]),
          );

          if (c.description) {
            card.appendChild(el("div", { className: "merchant-detail-line", text: c.description }));
          }

          const roleChips = c.allowed_roles.map((r) => {
            if (r === "tourist") {
              return el("span", { className: "pill pill-gold" }, [
                iconEl("tourist", "icon-sm"),
                "Tourist \u00B7 Visitors Welcome",
              ]);
            }
            return el("span", { className: roleBadgeClass(r), text: roleLabel(r) });
          });
          card.appendChild(el("div", { className: "merchant-meta" }, roleChips));

          card.appendChild(
            el("div", {
              className: "field-hint",
              text:
                String(c.lesson_refs.length) +
                " lesson(s) attached \u00B7 Updated " +
                formatUnixTime(c.created_at),
            }),
          );
          list.appendChild(card);
        }
        listCard.appendChild(list);
      }

      // Right Panel: Course Builder Form
      const editorCard = el("section", { className: "card" });
      const d = state.courseDraft;
      const isDirectNip07 = canDirectNip07ClassroomSign();

      editorCard.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h3", { className: "card-title" }, [
              iconEl("edit"),
              d.editingSlug ? "Edit Course (" + d.editingSlug + ")" : "Course Builder (kind:30004)",
            ]),
            el("p", {
              className: "card-subtitle",
              text: d.editingSlug
                ? "Publishing with the same slug cleanly replaces this course across the community relay."
                : "Create a community course, select who can access it, and attach ordered lessons.",
            }),
          ]),
          d.editingSlug
            ? el("span", { className: "pill pill-bitcoin", text: "Replaceable Update" })
            : el("span", { className: "pill pill-neutral", text: "New Course" }),
        ]),
      );

      const form = el("form", { className: "form-stack" });

      const htmlWarnSlot = el("div", { id: "course-html-warn-slot" });
      function refreshCourseHtmlWarning() {
        const tCheck = detectRawHtmlOrScript(d.title);
        const dCheck = detectRawHtmlOrScript(d.description);
        const msg = !tCheck.ok ? tCheck.reason : !dCheck.ok ? dCheck.reason : null;
        if (msg) {
          htmlWarnSlot.replaceChildren(
            el("div", { className: "banner banner-danger", role: "alert" }, [
              iconEl("warning", "icon-sm icon-danger"),
              el("span", { text: msg }),
            ]),
          );
        } else {
          htmlWarnSlot.replaceChildren();
        }
      }

      const titleInput = el("input", {
        id: "course-title-input",
        className: "input",
        type: "text",
        maxlength: "128",
        required: true,
        placeholder: "e.g. Community Tour & Local Bitcoin Basics",
        value: d.title,
      });
      const slugInput = el("input", {
        id: "course-slug-input",
        className: "input input-mono",
        type: "text",
        maxlength: "128",
        required: true,
        readonly: Boolean(d.editingSlug),
        placeholder: "e.g. community-tour-basics",
        value: d.slug,
      });

      titleInput.addEventListener("input", function () {
        d.title = titleInput.value;
        if (!d.editingSlug && !d.slugTouched) {
          d.slug = slugifyClassroomId(d.title);
          slugInput.value = d.slug;
        }
        refreshCourseHtmlWarning();
      });
      slugInput.addEventListener("input", function () {
        d.slugTouched = true;
        d.slug = slugInput.value.trim().toLowerCase();
      });

      const descInput = el("textarea", {
        id: "course-desc-input",
        className: "textarea",
        rows: "3",
        placeholder: "Plain-text summary of what learners will cover (no raw HTML).",
        value: d.description,
      });
      descInput.value = d.description;
      descInput.addEventListener("input", function () {
        d.description = descInput.value;
        refreshCourseHtmlWarning();
      });

      form.appendChild(
        el("div", { className: "form-grid-2" }, [
          el("div", { className: "field" }, [el("label", { for: "course-title-input", text: "Course Title" }), titleInput]),
          el("div", { className: "field" }, [
            el("label", { for: "course-slug-input", text: "URL-Safe Slug (d tag)" }),
            slugInput,
          ]),
        ]),
      );
      form.appendChild(
        el("div", { className: "field" }, [
          el("label", { for: "course-desc-input", text: "Course Description (Plain Text)" }),
          descInput,
        ]),
      );

      // Course Cover Image Uploader (ADR-0006 §14.1 — CSP-safe data: preview, zero external img src)
      const coverField = el("div", { className: "field" }, [
        el("label", { for: "course-cover-input", text: "Course Cover Image" }),
      ]);
      const coverBox = el("div", { className: "course-cover-box" });
      const coverInput = el("input", {
        id: "course-cover-input",
        className: "course-cover-file-input",
        type: "file",
        accept: "image/jpeg,image/png,image/webp",
        disabled: !perms.canWriteClassroom || d.coverUploading,
      });

      coverInput.addEventListener("change", async function () {
        const files = coverInput.files;
        const selected = files && files.length > 0 ? files[0] : null;
        if (!selected) return;

        const mime = typeof selected.type === "string" ? selected.type.split(";")[0].trim().toLowerCase() : "";
        if (!ALLOWED_COVER_MIMES.has(mime)) {
          d.coverError = "Cover image must be JPEG, PNG, or WebP.";
          coverInput.value = "";
          showToast(d.coverError, "danger");
          render();
          return;
        }
        const sizeNum = Number(selected.size);
        if (!Number.isFinite(sizeNum) || sizeNum <= 0 || sizeNum > MAX_COVER_BYTES) {
          d.coverError = "Cover image must be between 1 byte and 2 MB.";
          coverInput.value = "";
          showToast(d.coverError, "danger");
          render();
          return;
        }

        const seq = (d.coverUploadSeq || 0) + 1;
        d.coverUploadSeq = seq;
        const epoch = state.coverSessionEpoch;
        const prevCoverUrl = d.coverImageUrl;
        const prevPreview = d.coverPreviewDataUrl;
        const prevUploadedSuccess = d.coverUploadedSuccess;

        d.coverUploading = true;
        d.coverUploadedSuccess = false;
        d.coverError = null;
        render();

        let localDataUrl = null;
        try {
          localDataUrl = await readCoverFileAsSafeDataUrl(selected);
        } catch (readErr) {
          if (state.courseDraft !== d || d.coverUploadSeq !== seq || epoch !== state.coverSessionEpoch) return;
          d.coverUploading = false;
          d.coverError = readErr ? readErr.message : "Could not preview selected cover image.";
          showToast(d.coverError, "danger");
          render();
          return;
        }

        if (state.courseDraft !== d || d.coverUploadSeq !== seq || epoch !== state.coverSessionEpoch) return;
        d.coverPreviewDataUrl = localDataUrl;
        render();

        try {
          const uploaded = await api.uploadClassroomCover(selected);
          if (state.courseDraft !== d || d.coverUploadSeq !== seq || epoch !== state.coverSessionEpoch) return;
          d.coverImageUrl = uploaded.url;
          d.coverUploading = false;
          d.coverUploadedSuccess = true;
          d.coverError = null;
          if (isSafeImageDataUrl(localDataUrl)) {
            if (state.coverPreviewCache.size >= 64) {
              const oldestKey = state.coverPreviewCache.keys().next().value;
              if (oldestKey) state.coverPreviewCache.delete(oldestKey);
            }
            state.coverPreviewCache.set(uploaded.sha256, localDataUrl);
            state.coverPreviewFailed.delete(uploaded.sha256);
          }
          showToast("Cover uploaded to community Blossom", "positive");
        } catch (uploadErr) {
          if (state.courseDraft !== d || d.coverUploadSeq !== seq || epoch !== state.coverSessionEpoch) return;
          d.coverImageUrl = prevCoverUrl;
          d.coverPreviewDataUrl = prevPreview;
          d.coverUploadedSuccess = prevUploadedSuccess;
          d.coverUploading = false;
          d.coverError = uploadErr ? uploadErr.message : "Could not upload cover image.";
          showToast(d.coverError, "danger");
        } finally {
          if (state.courseDraft === d && d.coverUploadSeq === seq && epoch === state.coverSessionEpoch) {
            render();
          }
        }
      });

      const coverStatusPills = [];
      if (d.coverUploading) {
        coverStatusPills.push(
          el("span", { className: "pill pill-gold" }, [iconEl("clock", "icon-sm"), "Uploading cover\u2026"]),
        );
      } else if (d.coverUploadedSuccess && d.coverImageUrl) {
        coverStatusPills.push(
          el("span", { className: "pill pill-positive" }, [
            iconEl("check-circle", "icon-sm icon-positive"),
            "Cover uploaded to community Blossom",
          ]),
        );
      } else if (d.coverImageUrl) {
        const savedSha = extractBlossomCoverSha256(d.coverImageUrl);
        coverStatusPills.push(
          el("span", { className: "pill pill-neutral mono" }, [
            iconEl("check-circle", "icon-sm"),
            savedSha ? "Blossom " + shortHex(savedSha, 8, 6) : "Blossom cover attached",
          ]),
        );
      }

      const coverActionChildren = [coverInput];
      if ((d.coverImageUrl || d.coverPreviewDataUrl) && perms.canWriteClassroom) {
        const removeCoverBtn = el("button", { type: "button", className: "btn btn-danger btn-sm" }, [
          iconEl("trash", "icon-sm icon-danger"),
          "Remove Cover",
        ]);
        removeCoverBtn.addEventListener("click", function () {
          d.coverUploadSeq = (d.coverUploadSeq || 0) + 1;
          d.coverImageUrl = null;
          d.coverPreviewDataUrl = null;
          d.coverUploading = false;
          d.coverUploadedSuccess = false;
          d.coverError = null;
          render();
        });
        coverActionChildren.push(el("div", { className: "btn-row" }, [removeCoverBtn]));
      }
      if (coverStatusPills.length > 0) {
        coverActionChildren.push(el("div", { className: "merchant-meta" }, coverStatusPills));
      }
      if (d.coverError) {
        coverActionChildren.push(
          el("div", { className: "banner banner-danger", role: "alert" }, [
            iconEl("warning", "icon-sm icon-danger"),
            el("span", { text: d.coverError }),
          ]),
        );
      }

      const coverRowChildren = [];
      if (d.coverPreviewDataUrl || d.coverImageUrl) {
        const previewFrame = el("div", { className: "course-cover-preview-frame" });
        if (isSafeImageDataUrl(d.coverPreviewDataUrl)) {
          previewFrame.appendChild(
            createSafeCoverImg(d.coverPreviewDataUrl, "Course cover preview", "course-cover-preview-img"),
          );
        } else if (d.coverImageUrl) {
          const existingSha = extractBlossomCoverSha256(d.coverImageUrl);
          if (existingSha) {
            const expectedCoverUrl = d.coverImageUrl;
            const epoch = state.coverSessionEpoch;
            previewFrame.appendChild(
              el("span", {
                className: "course-cover-placeholder",
                text: state.coverPreviewFailed.has(existingSha) ? "Preview unavailable" : "Loading preview\u2026",
              }),
            );
            ensureCoverDataUrl(existingSha).then(function (dataUrl) {
              if (
                !previewFrame.isConnected ||
                epoch !== state.coverSessionEpoch ||
                state.courseDraft !== d ||
                d.coverImageUrl !== expectedCoverUrl
              ) {
                return;
              }
              const img = createSafeCoverImg(dataUrl, "Course cover preview", "course-cover-preview-img");
              if (img) {
                d.coverPreviewDataUrl = dataUrl;
                previewFrame.replaceChildren(img);
              } else {
                previewFrame.replaceChildren(
                  el("span", { className: "course-cover-placeholder", text: "Preview unavailable" }),
                );
              }
            });
          }
        }
        coverRowChildren.push(previewFrame);
      }
      coverRowChildren.push(el("div", { className: "course-cover-controls" }, coverActionChildren));
      coverBox.appendChild(el("div", { className: "course-cover-preview-wrap" }, coverRowChildren));
      coverField.appendChild(coverBox);
      coverField.appendChild(
        el("div", {
          className: "field-hint",
          text: "Optional \u00B7 JPEG, PNG, or WebP up to 2 MB \u00B7 EXIF metadata stripped automatically",
        }),
      );
      form.appendChild(coverField);

      form.appendChild(htmlWarnSlot);
      refreshCourseHtmlWarning();

      // Per-Course Role Checkboxes (Tourist highlighted in warm Sun Gold!)
      const rolesSection = el("div", { className: "field" }, [
        el("label", { text: "Who Can Access This Course? (Select at least 1 role)" }),
      ]);

      const touristDef = CLASSROOM_ROLES[0];
      const touristCb = el("input", {
        type: "checkbox",
        checked: d.allowedRoles.has(touristDef.id),
      });
      touristCb.addEventListener("change", function () {
        if (touristCb.checked) {
          d.allowedRoles.add(touristDef.id);
        } else {
          d.allowedRoles.delete(touristDef.id);
        }
      });
      rolesSection.appendChild(
        el("label", { className: "role-check-tourist" }, [
          touristCb,
          iconEl("tourist", "icon-sm"),
          el("span", { text: touristDef.label }),
        ]),
      );

      const otherRolesGrid = el("div", { className: "role-checkbox-grid" });
      for (let i = 1; i < CLASSROOM_ROLES.length; i += 1) {
        const rd = CLASSROOM_ROLES[i];
        const cb = el("input", {
          type: "checkbox",
          checked: d.allowedRoles.has(rd.id),
        });
        cb.addEventListener("change", function () {
          if (cb.checked) {
            d.allowedRoles.add(rd.id);
          } else {
            d.allowedRoles.delete(rd.id);
          }
        });
        otherRolesGrid.appendChild(el("label", { className: "role-check-item" }, [cb, rd.label]));
      }
      rolesSection.appendChild(otherRolesGrid);
      form.appendChild(rolesSection);

      // Ordered Lesson Picker (kind:30023 references)
      const pickerField = el("div", { className: "field" }, [
        el("label", { text: "Ordered Lessons (attaches [\"a\", \"30023:<author>:<slug>\"] tags)" }),
      ]);

      if (state.classroomLessons.length === 0) {
        pickerField.appendChild(
          el("div", {
            className: "field-hint",
            text: "Publish lessons in the Lessons sub-tab first, then attach and order them here.",
          }),
        );
      } else {
        const lessonByRef = new Map();
        const allRefs = [];
        for (let i = 0; i < state.classroomLessons.length; i += 1) {
          const l = state.classroomLessons[i];
          if (!HEX64_RE.test(l.author_pubkey) || !isValidClassroomSlug(l.d_slug)) continue;
          const ref = "30023:" + l.author_pubkey + ":" + l.d_slug;
          lessonByRef.set(ref, l);
          allRefs.push(ref);
        }

        // Render selected lessons first in order, then unselected lessons
        const orderedDisplayRefs = [];
        const selectedSet = new Set(d.lessonRefs);
        for (let i = 0; i < d.lessonRefs.length; i += 1) {
          orderedDisplayRefs.push(d.lessonRefs[i]);
        }
        for (let i = 0; i < allRefs.length; i += 1) {
          if (!selectedSet.has(allRefs[i])) orderedDisplayRefs.push(allRefs[i]);
        }

        const pickerList = el("div", { className: "lesson-picker-list" });
        for (let i = 0; i < orderedDisplayRefs.length; i += 1) {
          const ref = orderedDisplayRefs[i];
          const lessonObj = lessonByRef.get(ref);
          const selIdx = d.lessonRefs.indexOf(ref);
          const isSelected = selIdx !== -1;

          const cb = el("input", { type: "checkbox", checked: isSelected });
          cb.addEventListener("change", function () {
            if (cb.checked) {
              if (!d.lessonRefs.includes(ref)) d.lessonRefs.push(ref);
            } else {
              d.lessonRefs = d.lessonRefs.filter((r) => r !== ref);
            }
            render();
          });

          const left = el("label", { className: "lesson-picker-left" }, [
            cb,
            isSelected ? el("span", { className: "lesson-order-badge", text: String(selIdx + 1) }) : null,
            el("div", null, [
              el("div", {
                className: "toggle-title",
                text: lessonObj ? lessonObj.title : ref,
              }),
              el("div", {
                className: "field-hint mono",
                text: lessonObj ? lessonObj.d_slug + (lessonObj.duration ? " \u00B7 " + lessonObj.duration : "") : ref,
              }),
            ]),
          ]);

          const rowChildren = [left];
          if (isSelected) {
            const upBtn = el(
              "button",
              {
                type: "button",
                className: "btn btn-ghost btn-sm",
                disabled: selIdx === 0,
                "aria-label": "Move lesson up",
              },
              iconEl("arrow-up", "icon-sm"),
            );
            upBtn.addEventListener("click", function () {
              if (selIdx <= 0) return;
              const tmp = d.lessonRefs[selIdx - 1];
              d.lessonRefs[selIdx - 1] = d.lessonRefs[selIdx];
              d.lessonRefs[selIdx] = tmp;
              render();
            });

            const downBtn = el(
              "button",
              {
                type: "button",
                className: "btn btn-ghost btn-sm",
                disabled: selIdx >= d.lessonRefs.length - 1,
                "aria-label": "Move lesson down",
              },
              iconEl("arrow-down", "icon-sm"),
            );
            downBtn.addEventListener("click", function () {
              if (selIdx >= d.lessonRefs.length - 1) return;
              const tmp = d.lessonRefs[selIdx + 1];
              d.lessonRefs[selIdx + 1] = d.lessonRefs[selIdx];
              d.lessonRefs[selIdx] = tmp;
              render();
            });
            rowChildren.push(el("div", { className: "btn-row" }, [upBtn, downBtn]));
          }

          pickerList.appendChild(
            el("div", { className: isSelected ? "lesson-picker-row is-selected" : "lesson-picker-row" }, rowChildren),
          );
        }
        pickerField.appendChild(pickerList);
      }
      form.appendChild(pickerField);

      // Dual Zero-Custody Publish Action
      const submitBtn = el(
        "button",
        {
          type: "submit",
          className: isDirectNip07 ? "btn btn-primary" : "btn btn-espresso",
          disabled: !perms.canWriteClassroom || state.classroomPublishing || d.coverUploading,
        },
        [
          iconEl(isDirectNip07 ? "key" : "send", isDirectNip07 ? "icon-sm" : "icon-sm icon-on-dark"),
          state.classroomPublishing
            ? "Publishing\u2026"
            : isDirectNip07
              ? "Sign & Publish Course (NIP-07)"
              : "Send to Kijiji Phone to Sign & Publish",
        ],
      );

      const resetBtn = el("button", { type: "button", className: "btn btn-ghost", text: "Reset Form" });
      resetBtn.addEventListener("click", function () {
        state.courseDraft = makeBlankCourseDraft();
        render();
      });

      form.addEventListener("submit", async function (evt) {
        evt.preventDefault();
        if (!perms.canWriteClassroom || state.classroomPublishing || d.coverUploading) return;
        let built;
        try {
          built = buildCourseEventDraft({
            slug: d.slug,
            title: d.title,
            description: d.description,
            cover_image_url: d.coverImageUrl,
            allowedRoles: d.allowedRoles,
            educatorPubkey: state.me ? state.me.pubkey : "",
            lessonRefs: d.lessonRefs,
          });
        } catch (err) {
          showToast(err ? err.message : "Invalid course fields", "danger");
          return;
        }
        const ok = await publishOrQueueClassroomDraft(built, "Course");
        if (ok && canDirectNip07ClassroomSign()) {
          state.courseDraft = makeBlankCourseDraft();
          render();
        }
      });

      form.appendChild(
        el("div", { className: "field-hint" }, [
          isDirectNip07
            ? "Zero server custody: your NIP-07 browser extension signs this kind:30004 course with your own key."
            : "Zero server custody: your Kijiji phone (Workshop \u2192 Admin Dashboard Login) signs this kind:30004 course with your device key.",
        ]),
      );
      form.appendChild(el("div", { className: "btn-row" }, [submitBtn, resetBtn]));
      editorCard.appendChild(form);

      split.appendChild(listCard);
      split.appendChild(editorCard);
      return split;
    }

    function renderClassroomLessonsPanel(perms) {
      const split = el("div", { className: "classroom-split" });

      // Left Panel: Published Lessons List
      const listCard = el("section", { className: "card" });
      const newLessonBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
        iconEl("plus", "icon-sm"),
        "New Lesson",
      ]);
      newLessonBtn.addEventListener("click", function () {
        state.lessonDraft = makeBlankLessonDraft();
        render();
      });

      listCard.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h3", { className: "card-title" }, [
              iconEl("book"),
              "Published Lessons (" + String(state.classroomLessons.length) + ")",
            ]),
            el("p", {
              className: "card-subtitle",
              text: "Nostr kind:30023 Markdown lessons with optional QuizSchemaV1 checks.",
            }),
          ]),
          perms.canWriteClassroom ? newLessonBtn : null,
        ]),
      );

      if (state.classroomLessons.length === 0) {
        listCard.appendChild(
          el("div", { className: "empty-state" }, [
            iconEl("book", "icon-xl"),
            el("p", { text: "No published lessons yet. Write your first lesson on the right." }),
          ]),
        );
      } else {
        const list = el("div", { className: "classroom-list" });
        for (let i = 0; i < state.classroomLessons.length; i += 1) {
          const l = state.classroomLessons[i];
          const isEditing = state.lessonDraft.editingSlug === l.d_slug;
          const card = el("article", { className: isEditing ? "lesson-card is-editing" : "lesson-card" });

          const editBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
            iconEl("edit", "icon-sm"),
            isEditing ? "Editing" : "Edit",
          ]);
          editBtn.addEventListener("click", function () {
            loadLessonIntoEditor(l);
          });

          card.appendChild(
            el("div", { className: "merchant-head" }, [
              el("div", null, [
                el("h4", { className: "merchant-name", text: l.title }),
                el("div", { className: "field-hint mono", text: "d:" + l.d_slug }),
              ]),
              perms.canWriteClassroom ? editBtn : null,
            ]),
          );

          if (l.summary) {
            card.appendChild(el("div", { className: "merchant-detail-line", text: l.summary }));
          }

          const pills = [];
          if (l.format) pills.push(el("span", { className: "pill pill-neutral", text: l.format }));
          if (l.duration) {
            pills.push(el("span", { className: "pill pill-neutral" }, [iconEl("clock", "icon-sm"), l.duration]));
          }
          if (l.course_slug) {
            pills.push(el("span", { className: "pill pill-neutral mono", text: "course:" + l.course_slug }));
          }
          if (l.has_quiz) {
            pills.push(el("span", { className: "pill pill-gold" }, [iconEl("quiz", "icon-sm"), "Quiz Attached"]));
          }
          card.appendChild(el("div", { className: "merchant-meta" }, pills));
          card.appendChild(el("div", { className: "field-hint", text: "Updated " + formatUnixTime(l.created_at) }));
          list.appendChild(card);
        }
        listCard.appendChild(list);
      }

      // Right Panel: Lesson Editor + Live Safe Markdown Preview + QuizSchemaV1 Builder
      const editorCard = el("section", { className: "card" });
      const d = state.lessonDraft;
      const isDirectNip07 = canDirectNip07ClassroomSign();

      editorCard.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h3", { className: "card-title" }, [
              iconEl("file"),
              d.editingSlug ? "Edit Lesson (" + d.editingSlug + ")" : "Lesson Editor (kind:30023)",
            ]),
            el("p", {
              className: "card-subtitle",
              text: "Safe plain Markdown preview (zero HTML) with optional offline self-check quiz.",
            }),
          ]),
          d.editingSlug
            ? el("span", { className: "pill pill-bitcoin", text: "Replaceable Update" })
            : el("span", { className: "pill pill-neutral", text: "New Lesson" }),
        ]),
      );

      const form = el("form", { className: "form-stack" });

      const htmlWarnSlot = el("div", { id: "lesson-html-warn-slot" });
      function collectLessonHtmlWarning() {
        const checks = [d.title, d.summary, d.duration, d.format, d.content];
        if (d.attachQuiz) {
          for (let i = 0; i < d.questions.length; i += 1) {
            const q = d.questions[i];
            checks.push(q.prompt_plain_text, q.explanation_plain_text);
            for (let j = 0; j < q.choices.length; j += 1) {
              checks.push(q.choices[j].text_plain_text);
            }
          }
        }
        for (let i = 0; i < checks.length; i += 1) {
          const res = detectRawHtmlOrScript(checks[i]);
          if (!res.ok) return res.reason;
        }
        return null;
      }

      let publishBtnRef = null;
      function refreshLessonHtmlWarning() {
        const msg = collectLessonHtmlWarning();
        if (msg) {
          htmlWarnSlot.replaceChildren(
            el("div", { className: "banner banner-danger", role: "alert" }, [
              iconEl("warning", "icon-sm icon-danger"),
              el("span", { text: msg }),
            ]),
          );
        } else {
          htmlWarnSlot.replaceChildren();
        }
        if (publishBtnRef) {
          publishBtnRef.disabled = !perms.canWriteClassroom || state.classroomPublishing || Boolean(msg);
        }
      }

      const titleIn = el("input", {
        id: "lesson-title-input",
        className: "input",
        type: "text",
        maxlength: "128",
        required: true,
        placeholder: "e.g. Protecting Your 12-Word Backup",
        value: d.title,
      });
      const slugIn = el("input", {
        id: "lesson-slug-input",
        className: "input input-mono",
        type: "text",
        maxlength: "128",
        required: true,
        readonly: Boolean(d.editingSlug),
        placeholder: "e.g. protecting-12-word-backup",
        value: d.slug,
      });
      titleIn.addEventListener("input", function () {
        d.title = titleIn.value;
        if (!d.editingSlug && !d.slugTouched) {
          d.slug = slugifyClassroomId(d.title);
          slugIn.value = d.slug;
        }
        refreshLessonHtmlWarning();
      });
      slugIn.addEventListener("input", function () {
        d.slugTouched = true;
        d.slug = slugIn.value.trim().toLowerCase();
      });

      const summaryIn = el("input", {
        id: "lesson-summary-input",
        className: "input",
        type: "text",
        maxlength: "240",
        placeholder: "Short plain-text summary shown in lesson cards",
        value: d.summary,
      });
      summaryIn.addEventListener("input", function () {
        d.summary = summaryIn.value;
        refreshLessonHtmlWarning();
      });

      const durationIn = el("input", {
        id: "lesson-duration-input",
        className: "input",
        type: "text",
        maxlength: "32",
        placeholder: "e.g. 5 min",
        value: d.duration,
      });
      durationIn.addEventListener("input", function () {
        d.duration = durationIn.value;
        refreshLessonHtmlWarning();
      });

      const formatSel = el("select", { id: "lesson-format-select", className: "select" });
      let foundFormat = false;
      for (let i = 0; i < LESSON_FORMATS.length; i += 1) {
        const fmt = LESSON_FORMATS[i];
        if (fmt === d.format) foundFormat = true;
        formatSel.appendChild(el("option", { value: fmt, selected: fmt === d.format, text: fmt }));
      }
      if (!foundFormat && d.format) {
        formatSel.appendChild(el("option", { value: d.format, selected: true, text: d.format }));
      }
      formatSel.addEventListener("change", function () {
        d.format = formatSel.value;
      });

      const courseSlugIn = el("input", {
        id: "lesson-course-slug-input",
        className: "input input-mono",
        type: "text",
        maxlength: "128",
        placeholder: "Optional course slug (e.g. community-tour)",
        value: d.courseSlug,
      });
      courseSlugIn.addEventListener("input", function () {
        d.courseSlug = courseSlugIn.value.trim().toLowerCase();
      });

      form.appendChild(
        el("div", { className: "form-grid-2" }, [
          el("div", { className: "field" }, [el("label", { for: "lesson-title-input", text: "Lesson Title" }), titleIn]),
          el("div", { className: "field" }, [el("label", { for: "lesson-slug-input", text: "URL-Safe Slug (d tag)" }), slugIn]),
        ]),
      );

      form.appendChild(
        el("div", { className: "field" }, [el("label", { for: "lesson-summary-input", text: "Summary" }), summaryIn]),
      );

      const courseFieldChildren = [
        el("label", { for: "lesson-course-slug-input", text: "Course Tag (Optional)" }),
        courseSlugIn,
      ];
      if (state.classroomCourses.length > 0) {
        const courseSel = el("select", { className: "select", "aria-label": "Pick existing course slug" });
        courseSel.appendChild(el("option", { value: "", text: "-- Pick existing course --" }));
        for (let i = 0; i < state.classroomCourses.length; i += 1) {
          const c = state.classroomCourses[i];
          courseSel.appendChild(
            el("option", {
              value: c.d_slug,
              selected: d.courseSlug === c.d_slug,
              text: c.title + " (" + c.d_slug + ")",
            }),
          );
        }
        courseSel.addEventListener("change", function () {
          d.courseSlug = courseSel.value;
          courseSlugIn.value = courseSel.value;
        });
        courseFieldChildren.splice(1, 0, courseSel);
      }

      form.appendChild(
        el("div", { className: "form-grid-3" }, [
          el("div", { className: "field" }, [el("label", { for: "lesson-duration-input", text: "Duration" }), durationIn]),
          el("div", { className: "field" }, [el("label", { for: "lesson-format-select", text: "Format" }), formatSel]),
          el("div", { className: "field" }, courseFieldChildren),
        ]),
      );

      // Markdown Editor + 100% DOM-Safe Live Preview
      const previewPane = el("div", { id: "lesson-md-preview", className: "md-preview" });
      const mdTextarea = el("textarea", {
        id: "lesson-content-md",
        className: "textarea textarea-md",
        rows: "10",
        required: true,
        placeholder: "# Heading\n\n## Key Steps\n- Write plain Markdown\n- Raw HTML tags (<...>) are blocked automatically",
      });
      mdTextarea.value = d.content;
      mdTextarea.addEventListener("input", function () {
        d.content = mdTextarea.value;
        renderSafeMarkdownPreview(previewPane, d.content);
        refreshLessonHtmlWarning();
      });
      renderSafeMarkdownPreview(previewPane, d.content);

      form.appendChild(
        el("div", { className: "md-editor-grid" }, [
          el("div", { className: "field" }, [
            el("label", { for: "lesson-content-md", text: "Markdown Content (Zero Raw HTML)" }),
            mdTextarea,
          ]),
          el("div", { className: "field" }, [
            el("label", null, [iconEl("eye", "icon-sm"), " Safe Live Preview (DOM-Only)"]),
            previewPane,
          ]),
        ]),
      );

      form.appendChild(htmlWarnSlot);

      // Optional Quiz Builder (QuizSchemaV1)
      const quizToggle = el("input", {
        id: "lesson-attach-quiz",
        type: "checkbox",
        checked: d.attachQuiz,
      });
      quizToggle.addEventListener("change", function () {
        d.attachQuiz = quizToggle.checked;
        if (d.attachQuiz && d.format === "Reading") {
          d.format = "Quiz";
        }
        if (d.attachQuiz && d.questions.length === 0) {
          d.questions = [makeBlankQuizQuestion(1)];
        }
        render();
      });

      form.appendChild(
        el("label", { className: "toggle-row", for: "lesson-attach-quiz" }, [
          el("div", null, [
            el("div", { className: "toggle-title" }, [iconEl("quiz", "icon-sm"), " Attach Self-Check Quiz (QuizSchemaV1)"]),
            el("div", {
              className: "toggle-desc",
              text: "Adds a structured offline multiple-choice quiz in the lesson's quiz_json tag.",
            }),
          ]),
          quizToggle,
        ]),
      );

      if (d.attachQuiz) {
        const qb = el("div", { className: "quiz-builder" });
        const pctInput = el("input", {
          id: "quiz-pass-threshold",
          className: "input",
          type: "number",
          min: "1",
          max: "100",
          value: String(d.passThresholdPct),
        });
        pctInput.addEventListener("input", function () {
          const v = Number.parseInt(pctInput.value, 10);
          if (Number.isFinite(v)) d.passThresholdPct = Math.min(100, Math.max(1, v));
        });
        qb.appendChild(
          el("div", { className: "form-grid-2" }, [
            el("div", { className: "field" }, [
              el("label", { for: "quiz-pass-threshold", text: "Pass Threshold (%)" }),
              pctInput,
            ]),
            el("div", { className: "field" }, [
              el("label", { text: "Schema Version" }),
              el("div", { className: "field-hint mono", text: "QuizSchemaV1 (schema_version: \"1\")" }),
            ]),
          ]),
        );

        for (let qIdx = 0; qIdx < d.questions.length; qIdx += 1) {
          const q = d.questions[qIdx];
          const qCard = el("div", { className: "quiz-question-card" });

          const qHeaderRight = [];
          if (d.questions.length > 1) {
            const rmQBtn = el("button", { type: "button", className: "btn btn-danger btn-sm" }, [
              iconEl("trash", "icon-sm icon-danger"),
              "Remove",
            ]);
            rmQBtn.addEventListener("click", function () {
              d.questions.splice(qIdx, 1);
              render();
            });
            qHeaderRight.push(rmQBtn);
          }

          qCard.appendChild(
            el("div", { className: "merchant-head" }, [
              el("strong", { text: "Question " + String(qIdx + 1) }),
              ...qHeaderRight,
            ]),
          );

          const promptIn = el("input", {
            className: "input",
            type: "text",
            placeholder: "Question prompt (plain text)",
            value: q.prompt_plain_text,
          });
          promptIn.addEventListener("input", function () {
            q.prompt_plain_text = promptIn.value;
            refreshLessonHtmlWarning();
          });
          qCard.appendChild(promptIn);

          const radioGroupName = "quiz-correct-q-" + String(qIdx);
          for (let cIdx = 0; cIdx < q.choices.length; cIdx += 1) {
            const ch = q.choices[cIdx];
            const radio = el("input", {
              type: "radio",
              name: radioGroupName,
              checked: q.correct_choice_id === ch.id,
              title: "Mark as correct answer",
              "aria-label": "Mark choice " + ch.id.toUpperCase() + " as correct",
            });
            radio.addEventListener("change", function () {
              if (radio.checked) {
                q.correct_choice_id = ch.id;
              }
            });

            const chInput = el("input", {
              className: "input",
              type: "text",
              placeholder: "Choice " + ch.id.toUpperCase() + " text (plain text)",
              value: ch.text_plain_text,
            });
            chInput.addEventListener("input", function () {
              ch.text_plain_text = chInput.value;
              refreshLessonHtmlWarning();
            });

            const choiceRowChildren = [
              radio,
              el("span", { className: "pill pill-neutral mono", text: ch.id.toUpperCase() }),
              chInput,
            ];
            if (q.choices.length > 2) {
              const rmChBtn = el(
                "button",
                { type: "button", className: "btn btn-ghost btn-sm", "aria-label": "Remove choice" },
                iconEl("close", "icon-sm"),
              );
              rmChBtn.addEventListener("click", function () {
                const removedId = ch.id;
                q.choices.splice(cIdx, 1);
                if (q.correct_choice_id === removedId && q.choices.length > 0) {
                  q.correct_choice_id = q.choices[0].id;
                }
                render();
              });
              choiceRowChildren.push(rmChBtn);
            }
            qCard.appendChild(el("div", { className: "quiz-choice-row" }, choiceRowChildren));
          }

          if (q.choices.length < 4) {
            const addChBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, [
              iconEl("plus", "icon-sm"),
              "Add Choice",
            ]);
            addChBtn.addEventListener("click", function () {
              const used = new Set(q.choices.map((x) => x.id));
              const nextId = ["a", "b", "c", "d"].find((id) => !used.has(id)) || "c" + String(q.choices.length + 1);
              q.choices.push({ id: nextId, text_plain_text: "" });
              render();
            });
            qCard.appendChild(el("div", { className: "btn-row" }, [addChBtn]));
          }

          const expIn = el("input", {
            className: "input",
            type: "text",
            placeholder: "Optional explanation shown after answering (plain text)",
            value: q.explanation_plain_text || "",
          });
          expIn.addEventListener("input", function () {
            q.explanation_plain_text = expIn.value;
            refreshLessonHtmlWarning();
          });
          qCard.appendChild(expIn);

          qb.appendChild(qCard);
        }

        const addQBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
          iconEl("plus", "icon-sm"),
          "Add Question",
        ]);
        addQBtn.addEventListener("click", function () {
          d.questions.push(makeBlankQuizQuestion(d.questions.length + 1));
          render();
        });
        qb.appendChild(el("div", { className: "btn-row" }, [addQBtn]));
        form.appendChild(qb);
      }

      const publishBtn = el(
        "button",
        {
          type: "submit",
          className: isDirectNip07 ? "btn btn-primary" : "btn btn-espresso",
          disabled: !perms.canWriteClassroom || state.classroomPublishing,
        },
        [
          iconEl(isDirectNip07 ? "key" : "send", isDirectNip07 ? "icon-sm" : "icon-sm icon-on-dark"),
          state.classroomPublishing
            ? "Publishing\u2026"
            : isDirectNip07
              ? "Sign & Publish Lesson (NIP-07)"
              : "Send to Kijiji Phone to Sign & Publish",
        ],
      );
      publishBtnRef = publishBtn;
      refreshLessonHtmlWarning();

      const resetBtn = el("button", { type: "button", className: "btn btn-ghost", text: "Reset Form" });
      resetBtn.addEventListener("click", function () {
        state.lessonDraft = makeBlankLessonDraft();
        render();
      });

      form.addEventListener("submit", async function (evt) {
        evt.preventDefault();
        if (!perms.canWriteClassroom || state.classroomPublishing) return;
        let built;
        try {
          built = buildLessonEventDraft({
            slug: d.slug,
            title: d.title,
            summary: d.summary,
            courseSlug: d.courseSlug,
            duration: d.duration,
            format: d.format,
            content: d.content,
            attachQuiz: d.attachQuiz,
            passThresholdPct: d.passThresholdPct,
            questions: d.questions,
          });
        } catch (err) {
          showToast(err ? err.message : "Invalid lesson fields", "danger");
          return;
        }
        const ok = await publishOrQueueClassroomDraft(built, "Lesson");
        if (ok && canDirectNip07ClassroomSign()) {
          state.lessonDraft = makeBlankLessonDraft();
          render();
        }
      });

      form.appendChild(el("div", { className: "btn-row" }, [publishBtn, resetBtn]));
      editorCard.appendChild(form);

      split.appendChild(listCard);
      split.appendChild(editorCard);
      return split;
    }

    function renderClassroomPendingPanel() {
      const card = el("section", { className: "card" });
      const refreshBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
        iconEl("refresh", "icon-sm"),
        "Refresh Queue",
      ]);
      refreshBtn.addEventListener("click", function () {
        loadClassroom(false).then(render);
      });

      card.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h3", { className: "card-title" }, [
              iconEl("phone"),
              "Pending Phone Signatures (" + String(state.pendingSignRequests.length) + ")",
            ]),
            el("p", {
              className: "card-subtitle",
              text: "Unsigned drafts queued strictly for your pubkey. Open Kijiji App \u2192 Workshop \u2192 Admin Dashboard Login to approve and sign on your phone.",
            }),
          ]),
          refreshBtn,
        ]),
      );

      if (state.pendingSignRequests.length === 0) {
        card.appendChild(
          el("div", { className: "empty-state" }, [
            iconEl("check-circle", "icon-xl icon-positive"),
            el("p", { text: "No pending drafts awaiting phone signature." }),
          ]),
        );
        return card;
      }

      const list = el("div", { className: "stack-md" });
      for (let i = 0; i < state.pendingSignRequests.length; i += 1) {
        const req = state.pendingSignRequests[i];
        const kindLabel = req.kind === 30004 ? "Course (kind:30004)" : "Lesson (kind:30023)";
        const cancelBtn = el("button", { type: "button", className: "btn btn-danger btn-sm" }, [
          iconEl("trash", "icon-sm icon-danger"),
          "Cancel Draft",
        ]);
        cancelBtn.addEventListener("click", function () {
          cancelPendingSignReq(req.req_id);
        });

        list.appendChild(
          el("div", { className: "pending-sign-item" }, [
            el("div", null, [
              el("div", { className: "merchant-meta" }, [
                el("span", { className: "pill pill-gold", text: kindLabel }),
                el("strong", { text: req.summary_label || req.d_slug }),
                el("span", { className: "pill pill-neutral mono", text: "d:" + req.d_slug }),
              ]),
              el("div", {
                className: "field-hint mono",
                text: "Request " + shortHex(req.req_id, 10, 6) + " \u00B7 Created " + formatUnixTime(req.created_at_unix),
              }),
              el("div", {
                className: "field-hint mono",
                "data-sign-expires": String(req.expires_at_unix),
                text: "Expires in " + formatCountdownSeconds(req.expires_at_unix),
              }),
            ]),
            cancelBtn,
          ]),
        );
      }
      card.appendChild(list);
      return card;
    }

    function renderClassroomTab(perms) {
      const wrap = el("div", { className: "stack-lg" });

      // Live Pending Phone Signatures Banner slot (auto-updated every 3 s)
      const pendingSlot = el("div", { id: "classroom-pending-banner-slot" });
      const pendingBanner = renderPendingSignBanner();
      if (pendingBanner) {
        pendingSlot.appendChild(pendingBanner);
      }
      wrap.appendChild(pendingSlot);

      // Sub-tab Toolbar
      const subPills = el("div", { className: "pill-group", role: "tablist", "aria-label": "Classroom sections" });
      const subTabs = [
        {
          id: "courses",
          icon: "graduation-cap",
          label: "Courses (" + String(state.classroomCourses.length) + ")",
        },
        {
          id: "lessons",
          icon: "book",
          label: "Lessons (" + String(state.classroomLessons.length) + ")",
        },
        {
          id: "pending",
          icon: "phone",
          label: "Pending Phone Signatures (" + String(state.pendingSignRequests.length) + ")",
        },
      ];
      for (let i = 0; i < subTabs.length; i += 1) {
        const st = subTabs[i];
        const btn = el(
          "button",
          {
            type: "button",
            role: "tab",
            "aria-selected": state.classroomSubTab === st.id ? "true" : "false",
            className: state.classroomSubTab === st.id ? "filter-pill is-active" : "filter-pill",
          },
          [iconEl(st.icon, "icon-sm"), st.label],
        );
        btn.addEventListener("click", function () {
          state.classroomSubTab = st.id;
          render();
        });
        subPills.appendChild(btn);
      }

      const refreshBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
        iconEl("refresh", "icon-sm"),
        state.classroomLoading ? "Refreshing\u2026" : "Refresh Classroom",
      ]);
      refreshBtn.addEventListener("click", function () {
        loadClassroom(false).then(render);
      });

      wrap.appendChild(el("div", { className: "toolbar" }, [subPills, refreshBtn]));

      if (state.classroomSubTab === "courses") {
        wrap.appendChild(renderClassroomCoursesPanel(perms));
      } else if (state.classroomSubTab === "lessons") {
        wrap.appendChild(renderClassroomLessonsPanel(perms));
      } else {
        wrap.appendChild(renderClassroomPendingPanel());
      }

      return wrap;
    }

    // ==================== MAIN RENDER ====================

    function render() {
      if (state.view === "login") {
        destroyMapPickers();
        stopSignPollTimers();
        appRoot.replaceChildren(renderLoginView());
        return;
      }

      const perms = getPermissions();
      const shell = el("div", { className: "app-root" });
      shell.appendChild(renderTopBar(perms));
      shell.appendChild(renderNavBar(perms));

      const main = el("main", { className: "main-content" });
      if (state.activeTab === "map") {
        main.appendChild(renderMapTab(perms));
      } else if (state.activeTab === "merchants") {
        main.appendChild(renderMerchantsTab(perms));
      } else if (state.activeTab === "classroom" && perms.canReadClassroom) {
        main.appendChild(renderClassroomTab(perms));
      } else if (state.activeTab === "members" && perms.canViewMembers) {
        main.appendChild(renderMembersTab(perms));
      } else if (state.activeTab === "audit" && perms.canViewAudit) {
        main.appendChild(renderAuditTab());
      } else {
        main.appendChild(renderMapTab(perms));
      }

      shell.appendChild(main);

      const shopModal = renderShopInviteModal(perms);
      if (shopModal) shell.appendChild(shopModal);

      const claimModal = renderClaimApproveModal(perms);
      if (claimModal) shell.appendChild(claimModal);

      appRoot.replaceChildren(shell);
    }

    // Initial boot: render Login screen & start Workshop QR challenge
    render();
    startQrChallenge();
  }

  root.KijijiAdminNormalizers = Object.freeze({
    INVITE_ROLES,
    CLASSROOM_ROLES,
    normalizeMapConfig,
    normalizeVerifiedMerchant,
    normalizeOsmMerchant,
    normalizeMerchantsResponse,
    normalizeMember,
    normalizeInvite,
    normalizeMerchantClaim,
    normalizeClassroomCourse,
    normalizeClassroomLesson,
    normalizeSignRequest,
    normalizeClassroomResponse,
    extractOsmSyncCounts,
    buildMapPins,
    slugifyClassroomId,
    isValidClassroomSlug,
    detectRawHtmlOrScript,
    parseSafeMarkdownBlocks,
    renderSafeMarkdownPreview,
    buildQuizSchemaV1,
    buildCourseEventDraft,
    buildLessonEventDraft,
    parseBlossomCoverUrl,
    isValidBlossomCoverUrl,
    extractBlossomCoverSha256,
    isSafeImageDataUrl,
  });

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initAdminApp);
    } else {
      initAdminApp();
    }
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
