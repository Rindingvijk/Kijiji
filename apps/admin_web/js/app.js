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
  const CLASSROOM_QUIZ_MAX_QUESTIONS = 20;
  const LESSON_REF_RE = /^30023:[0-9a-f]{64}:[a-z0-9][a-z0-9_-]{0,127}$/;
  const HEX64_RE = /^[0-9a-f]{64}$/;
  const ALLOWED_COVER_MIMES = new Set(["image/jpeg", "image/png", "image/webp"]);
  const MAX_COVER_BYTES = 2 * 1024 * 1024;
  const MAX_MARKDOWN_IMPORT_BYTES = 64 * 1024;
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
    "house",
    "menu",
    "relay",
    "arrow-right",
    "home-heart",
    "megaphone",
    "chat-bubble",
    "wrench",
    "sparkle",
    "plug",
    "gear",
    "upload",
    "lightbulb",
    "list",
    "image",
    "info",
    "arrow-left",
  ]);

  const COURSE_COVER_PRESETS = Object.freeze([
    { id: "village", label: "Community & Village", src: "assets/cover_village.png" },
    { id: "market", label: "Local Market", src: "assets/cover_market.png" },
    { id: "savings", label: "Savings & Wallet", src: "assets/cover_savings.jpg" },
    { id: "classroom", label: "Classroom", src: "assets/cover_classroom.png" },
  ]);

  const SAFE_COVER_SRC_RE = /^assets\/[a-z0-9][a-z0-9_-]*\.(?:png|jpg|jpeg|webp)$/;

  // Canonical 12-item default community market categories (`crates/core-protocol-engine/src/commerce.rs`)
  const DEFAULT_MARKET_CATEGORIES = Object.freeze([
    "Food & Groceries",
    "Fresh Produce",
    "Clothing & Shoes",
    "Goods",
    "Home & Living",
    "Electronics",
    "Tools & Hardware",
    "Services",
    "Crafts",
    "Health & Beauty",
    "Bikes & Transport",
    "Other",
  ]);
  const RESERVED_MARKET_CATEGORY_KEYWORDS = Object.freeze([
    "verified",
    "official",
    "steward",
    "admin",
    "moderator",
  ]);
  const MARKET_CATEGORIES_MIN = 1;
  const MARKET_CATEGORIES_MAX = 20;
  const LANGUAGE_PRESETS = Object.freeze(["en", "sw", "nl", "fr", "es", "de", "pt", "ar"]);
  const CURRENCY_PRESETS = Object.freeze(["KES", "USD", "EUR", "TZS", "UGX", "ZAR", "SATS"]);
  const REPORT_CATEGORY_META = Object.freeze({
    spam: { label: "Spam", cls: "pill pill-bitcoin" },
    scam: { label: "Scam", cls: "pill pill-danger" },
    harassment: { label: "Harassment", cls: "pill pill-danger" },
    illegal: { label: "Illegal", cls: "pill pill-danger" },
    off_topic: { label: "Off-Topic", cls: "pill pill-neutral" },
  });
  const MEMBER_GROUP_SUFFIX_RE = /^[a-z0-9][a-z0-9-]*$/;
  const RESERVED_OFFICIAL_CHANNEL_SLUGS = new Set([
    "general",
    "announcements",
    "discounts",
    "board-private",
    "program-mothers",
    "merchants",
  ]);
  const DEFAULT_E2EE_BOUNDARY_NOTICE =
    "Private by design: 1-on-1 direct messages, private encrypted groups, and Board Private conversations are end-to-end encrypted and invisible to this server.";
  const DEFAULT_ENCRYPTED_REPORTS_NOTICE =
    "Anonymous report counts appear here so stewards can act quickly. Full confidential member reports stay encrypted on steward phones.";

  const AVATAR_CACHE_MAX_ENTRIES = 256;
  const AVATAR_FAILED_MAX_ENTRIES = 512;
  const AVATAR_MONOGRAM_PALETTES = Object.freeze([
    Object.freeze({ id: "terracotta", cls: "avatar-tone-terracotta", bg: "#FBECE6", ink: "#7C2D12" }),
    Object.freeze({ id: "ochre", cls: "avatar-tone-ochre", bg: "#FEF5D4", ink: "#1E1512" }),
    Object.freeze({ id: "sage", cls: "avatar-tone-sage", bg: "#E6F4EC", ink: "#134E31" }),
    Object.freeze({ id: "cappuccino", cls: "avatar-tone-cappuccino", bg: "#F2E7DC", ink: "#3F2A1D" }),
    Object.freeze({ id: "espresso", cls: "avatar-tone-espresso", bg: "#33251F", ink: "#F7F1E8" }),
    Object.freeze({ id: "teal", cls: "avatar-tone-teal", bg: "#E4F5F3", ink: "#114E4A" }),
  ]);

  function sanitizeOptionalString(value) {
    if (typeof value !== "string") return null;
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }

  function sanitizeOptionalHex64(value) {
    if (typeof value !== "string") return null;
    const trimmed = value.trim().toLowerCase();
    return HEX64_RE.test(trimmed) ? trimmed : null;
  }

  function pickAvatarMonogramPalette(pubkey) {
    const key = String(pubkey || "").trim().toLowerCase();
    let hash = 2166136261;
    for (let i = 0; i < key.length; i += 1) {
      hash ^= key.charCodeAt(i);
      hash = Math.imul(hash, 16777619) >>> 0;
    }
    hash ^= hash >>> 16;
    hash = Math.imul(hash, 2246822507) >>> 0;
    hash = (hash ^ (hash >>> 13)) >>> 0;
    return AVATAR_MONOGRAM_PALETTES[hash % AVATAR_MONOGRAM_PALETTES.length];
  }

  function resolveIdentityDisplayName(opts) {
    const src = opts && typeof opts === "object" ? opts : {};
    const dn = sanitizeOptionalString(src.displayName ?? src.display_name);
    if (dn) return dn;
    const rawHandle = sanitizeOptionalString(src.handle ?? src.primary_handle);
    if (rawHandle) {
      return rawHandle.startsWith("@") ? rawHandle : "@" + rawHandle;
    }
    return sanitizeOptionalString(src.fallback) || "Community Member";
  }

  function computeWallClockSecondsLeft(deadlineMs, nowMs) {
    const now = typeof nowMs === "number" && Number.isFinite(nowMs) ? nowMs : Date.now();
    const target = Number(deadlineMs || 0);
    if (!Number.isFinite(target) || target <= now) return 0;
    return Math.max(0, Math.ceil((target - now) / 1000));
  }

  function createVolatileAvatarCache(fetchAvatarFn, maxEntries, maxFailedEntries) {
    const cap =
      typeof maxEntries === "number" && Number.isFinite(maxEntries) && maxEntries > 0
        ? Math.trunc(maxEntries)
        : AVATAR_CACHE_MAX_ENTRIES;
    const failedCap =
      typeof maxFailedEntries === "number" && Number.isFinite(maxFailedEntries) && maxFailedEntries > 0
        ? Math.trunc(maxFailedEntries)
        : AVATAR_FAILED_MAX_ENTRIES;
    const dataMap = new Map();
    const inFlight = new Map();
    const failed = new Set();
    let epoch = 0;

    function recordFailed(key) {
      if (failed.has(key)) failed.delete(key);
      if (failed.size >= failedCap) {
        const oldestFailed = failed.keys().next().value;
        if (oldestFailed !== undefined) failed.delete(oldestFailed);
      }
      failed.add(key);
    }

    function makeKey(pubkey, avatarSha256) {
      const pk = sanitizeOptionalHex64(pubkey);
      const sha = sanitizeOptionalHex64(avatarSha256);
      if (!pk || !sha) return null;
      return pk + ":" + sha;
    }

    function getCached(pubkey, avatarSha256) {
      const key = makeKey(pubkey, avatarSha256);
      if (!key || !dataMap.has(key)) return null;
      const val = dataMap.get(key);
      // Touch for LRU recency
      dataMap.delete(key);
      dataMap.set(key, val);
      return val;
    }

    function ensure(pubkey, avatarSha256) {
      const pk = sanitizeOptionalHex64(pubkey);
      const sha = sanitizeOptionalHex64(avatarSha256);
      if (!pk || !sha) return Promise.resolve(null);
      const key = pk + ":" + sha;
      if (dataMap.has(key)) {
        return Promise.resolve(getCached(pk, sha));
      }
      if (failed.has(key)) {
        return Promise.resolve(null);
      }
      if (inFlight.has(key)) {
        return inFlight.get(key);
      }
      if (typeof fetchAvatarFn !== "function") {
        return Promise.resolve(null);
      }
      const myEpoch = epoch;
      const job = Promise.resolve()
        .then(function () {
          return fetchAvatarFn(pk);
        })
        .then(function (dataUrl) {
          inFlight.delete(key);
          if (myEpoch !== epoch) return null;
          if (isSafeImageDataUrl(dataUrl)) {
            if (dataMap.size >= cap) {
              const oldestKey = dataMap.keys().next().value;
              if (oldestKey) dataMap.delete(oldestKey);
            }
            dataMap.set(key, dataUrl);
            failed.delete(key);
            return dataUrl;
          }
          recordFailed(key);
          return null;
        })
        .catch(function () {
          inFlight.delete(key);
          if (myEpoch === epoch) {
            recordFailed(key);
          }
          return null;
        });
      inFlight.set(key, job);
      return job;
    }

    function clear() {
      epoch += 1;
      dataMap.clear();
      inFlight.clear();
      failed.clear();
    }

    return {
      dataMap,
      inFlight,
      failed,
      getEpoch() {
        return epoch;
      },
      size() {
        return dataMap.size;
      },
      getCached,
      ensure,
      clear,
    };
  }

  function hasMemberStorefront(member, verifiedMerchants) {
    if (!member || typeof member !== "object") return false;
    if (Boolean(member.has_storefront)) return true;
    const pk = String(member.pubkey || "").trim().toLowerCase();
    if (!pk || !Array.isArray(verifiedMerchants)) return false;
    return verifiedMerchants.some(function (vm) {
      return Boolean(vm && vm.has_storefront && String(vm.shop_pubkey || "").trim().toLowerCase() === pk);
    });
  }

  function formatAuditActionLabel(rawAction) {
    const clean = String(rawAction || "").trim();
    if (!clean) return "Action";
    return clean
      .replace(/[_-]+/g, " ")
      .replace(/\b[a-z]/g, function (c) {
        return c.toUpperCase();
      });
  }

  function normalizeAdminMe(raw) {
    const src = raw && typeof raw === "object" ? raw : {};
    return {
      ...src,
      pubkey: sanitizeOptionalHex64(src.pubkey) || String(src.pubkey || "").toLowerCase(),
      display_name: sanitizeOptionalString(src.display_name),
      nip05: sanitizeOptionalString(src.nip05),
      avatar_sha256: sanitizeOptionalHex64(src.avatar_sha256),
      primary_handle: sanitizeOptionalString(src.primary_handle),
    };
  }

  function normalizeAuditEntry(item) {
    const src = item && typeof item === "object" ? item : {};
    return {
      ...src,
      seq: Number(src.seq || 0),
      timestamp_unix: Number(src.timestamp_unix || 0),
      steward_pubkey: sanitizeOptionalHex64(src.steward_pubkey) || String(src.steward_pubkey || "").toLowerCase(),
      steward_display_name: sanitizeOptionalString(src.steward_display_name),
      steward_handle: sanitizeOptionalString(src.steward_handle),
      steward_avatar_sha256: sanitizeOptionalHex64(src.steward_avatar_sha256),
      action: String(src.action || ""),
      target_ref: String(src.target_ref || ""),
      reason_code: String(src.reason_code || ""),
      entry_hash: String(src.entry_hash || ""),
      prev_hash: String(src.prev_hash || ""),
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

  function isSafeDisplayCoverSrc(value) {
    if (typeof value !== "string") return false;
    const trimmed = value.trim();
    if (!trimmed || trimmed.includes("..")) return false;
    return isSafeImageDataUrl(trimmed) || SAFE_COVER_SRC_RE.test(trimmed);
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

  function createSafeImageEl(src, altText, className, fallbackSrc) {
    const img = document.createElement("img");
    if (className) img.className = className;
    img.alt = String(altText || "Course cover preview");
    const chosen = isSafeDisplayCoverSrc(src)
      ? String(src).trim()
      : isSafeDisplayCoverSrc(fallbackSrc)
        ? String(fallbackSrc).trim()
        : COURSE_COVER_PRESETS[0].src;
    img.src = chosen;
    return img;
  }

  function resolveCourseCover(course, overrides) {
    const slug = String((course && course.d_slug) || "").trim().toLowerCase();
    if (overrides && slug && typeof overrides[slug] === "string" && isSafeDisplayCoverSrc(overrides[slug])) {
      return overrides[slug].trim();
    }
    const rawImg = String((course && course.image) || "").trim();
    if (SAFE_COVER_SRC_RE.test(rawImg)) {
      return rawImg;
    }
    const haystack = (slug + " " + String((course && course.title) || "")).toLowerCase();
    if (/(?:tour|village|walk|communit|neighbor|welcome)/.test(haystack)) {
      return COURSE_COVER_PRESETS[0].src;
    }
    if (/(?:merchant|market|shop|pos|store|trade|bakery|cafe)/.test(haystack)) {
      return COURSE_COVER_PRESETS[1].src;
    }
    if (/(?:sav|wallet|backup|lightning|bitcoin|sat|money|budget)/.test(haystack)) {
      return COURSE_COVER_PRESETS[2].src;
    }
    return COURSE_COVER_PRESETS[3].src;
  }

  const PLANNED_MODULES = Object.freeze({
    workshop: {
      title: "Workshop Toolbox",
      icon: "wrench",
      lead: "Curate the Workshop screen in the Kijiji app with house rules, verified stewards, and trusted community tools.",
      features: [
        { title: "Community Info Card", desc: "House rules, market schedule, and emergency community notices." },
        { title: "Verified Stewards", desc: "Choose Board-verified stewards that tourists can message in one tap." },
        { title: "External Tool Tiles", desc: "Add up to 24 role-gated tool shortcuts with Stift icons." },
        { title: "AI Tile Visibility", desc: "Enable or hide the optional AI helper tile per member role." },
      ],
    },
    ai: {
      title: "AI Assistant",
      icon: "sparkle",
      lead: "Connect an optional self-hosted local AI assistant for lesson drafting and member support without cloud lock-in.",
      features: [
        { title: "Local-First Provider", desc: "Point to a local or self-hosted model endpoint under your control." },
        { title: "Role Access Rules", desc: "Decide which roles can use AI assistance inside Workshop." },
        { title: "Lesson Drafting Helper", desc: "Optional outline and quiz drafting inside Classroom Studio." },
        { title: "Zero Data Leakage", desc: "Community data stays strictly inside your chosen host boundary." },
      ],
    },
    mcp: {
      title: "MCP / API",
      icon: "plug",
      lead: "Connect local automation tools and MCP clients securely to your community relay.",
      features: [
        { title: "Local MCP Bridge", desc: "Expose read/write community tools to local desktop assistants." },
        { title: "Scoped Access Tokens", desc: "Issue short-lived, role-bounded credentials for integrations." },
        { title: "Relay Health Endpoints", desc: "Inspect live API status and integration diagnostics." },
        { title: "Full Audit Visibility", desc: "Every API mutation lands in the community audit log." },
      ],
    },
    settings: {
      title: "Settings",
      icon: "gear",
      lead: "Manage community-wide defaults, security policies, and portable Sovereign Exit backups.",
      features: [
        { title: "Community Policies", desc: "Default member permissions, rate limits, and visitor rules." },
        { title: "Sovereign Exit Export", desc: "Download portable community backups anytime with zero lock-in." },
        { title: "Relay Operations", desc: "Storage health, retention windows, and maintenance controls." },
        { title: "Steward Security", desc: "Session timeout policies and signing preferences." },
      ],
    },
  });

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

  const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

  function bech32Polymod(values) {
    let chk = 1;
    for (let i = 0; i < values.length; i += 1) {
      const b = chk >>> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ values[i];
      for (let j = 0; j < 5; j += 1) {
        if ((b >>> j) & 1) {
          chk ^= BECH32_GEN[j];
        }
      }
    }
    return chk;
  }

  function bech32HrpExpand(hrp) {
    const out = [];
    for (let i = 0; i < hrp.length; i += 1) out.push(hrp.charCodeAt(i) >>> 5);
    out.push(0);
    for (let i = 0; i < hrp.length; i += 1) out.push(hrp.charCodeAt(i) & 31);
    return out;
  }

  function pubkeyHexToNpub(hexPubkey) {
    const clean = String(hexPubkey || "").trim().toLowerCase();
    if (!HEX64_RE.test(clean)) return clean;
    const bytes = [];
    for (let i = 0; i < 64; i += 2) {
      bytes.push(Number.parseInt(clean.slice(i, i + 2), 16));
    }
    const words = [];
    let acc = 0;
    let bits = 0;
    for (let i = 0; i < bytes.length; i += 1) {
      acc = (acc << 8) | bytes[i];
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        words.push((acc >>> bits) & 31);
      }
    }
    if (bits > 0) {
      words.push((acc << (5 - bits)) & 31);
    }
    const hrp = "npub";
    const checksumInput = bech32HrpExpand(hrp).concat(words, [0, 0, 0, 0, 0, 0]);
    const mod = bech32Polymod(checksumInput) ^ 1;
    let encoded = hrp + "1";
    for (let i = 0; i < words.length; i += 1) {
      encoded += BECH32_CHARSET[words[i]];
    }
    for (let i = 0; i < 6; i += 1) {
      encoded += BECH32_CHARSET[(mod >>> (5 * (5 - i))) & 31];
    }
    return encoded;
  }

  function formatNpubShort(hexOrNpub) {
    const str = String(hexOrNpub || "").trim();
    if (!str) return "";
    const npub = HEX64_RE.test(str.toLowerCase()) ? pubkeyHexToNpub(str) : str;
    if (npub.length <= 20) return npub;
    return npub.slice(0, 11) + "\u2026" + npub.slice(-6);
  }

  function formatRelayHost(origin) {
    const raw = String(origin || "").trim();
    if (!raw) return "local-relay";
    const idx = raw.indexOf("://");
    const stripped = idx >= 0 ? raw.slice(idx + 3) : raw;
    return stripped.replace(/\/+$/, "") || "local-relay";
  }

  function computeProfileInitials(displayName, primaryRole) {
    const clean = String(displayName || "")
      .replace(/^@+/, "")
      .trim();
    if (clean) {
      const parts = clean.split(/[\s._-]+/).filter(Boolean);
      if (parts.length >= 2) {
        return (parts[0][0] + parts[1][0]).toUpperCase();
      }
      return clean.slice(0, 2).toUpperCase();
    }
    const roleClean = String(primaryRole || "ST")
      .replace(/_/g, " ")
      .trim();
    const rParts = roleClean.split(/\s+/).filter(Boolean);
    if (rParts.length >= 2) {
      return (rParts[0][0] + rParts[1][0]).toUpperCase();
    }
    return roleClean.slice(0, 2).toUpperCase() || "ST";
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
    const displayName = sanitizeOptionalString(src.display_name);
    const primaryHandle = sanitizeOptionalString(src.primary_handle);
    return {
      id: "verified:" + (pubkey || String(src.id || "")),
      shop_pubkey: pubkey,
      has_storefront: hasStorefront,
      shop_name:
        rawName ||
        displayName ||
        (primaryHandle ? "@" + primaryHandle : "Verified Shop (" + shortHex(pubkey, 6, 4) + ")"),
      raw_shop_name: rawName,
      shop_category: String(src.shop_category || src.category || "merchant"),
      landmark_label: String(src.landmark_label || src.public_landmark_label || ""),
      lat: hasStorefront ? rawLat : null,
      lon: hasStorefront ? rawLon : null,
      publish_public_pin: Boolean(src.publish_public_pin),
      osm_node_id: src.osm_node_id !== null && src.osm_node_id !== undefined ? Number(src.osm_node_id) : null,
      updated_at_unix: Number(src.updated_at_unix || 0),
      primary_handle: primaryHandle,
      display_name: displayName,
      nip05: sanitizeOptionalString(src.nip05),
      avatar_sha256: sanitizeOptionalHex64(src.avatar_sha256),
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
      primary_handle: sanitizeOptionalString(src.primary_handle),
      display_name: sanitizeOptionalString(src.display_name),
      nip05: sanitizeOptionalString(src.nip05),
      avatar_sha256: sanitizeOptionalHex64(src.avatar_sha256),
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
      claimant_display_name: sanitizeOptionalString(src.claimant_display_name),
      claimant_nip05: sanitizeOptionalString(src.claimant_nip05),
      claimant_avatar_sha256: sanitizeOptionalHex64(src.claimant_avatar_sha256),
      claimant_handle: sanitizeOptionalString(src.claimant_handle),
      reviewed_by_pubkey: src.reviewed_by_pubkey ? String(src.reviewed_by_pubkey).toLowerCase() : null,
      reviewed_by_display_name: sanitizeOptionalString(src.reviewed_by_display_name),
      reviewed_by_handle: sanitizeOptionalString(src.reviewed_by_handle),
      reviewed_by_avatar_sha256: sanitizeOptionalHex64(src.reviewed_by_avatar_sha256),
      review_reason: String(src.review_reason || ""),
      created_at_unix: Number(src.created_at_unix || 0),
      updated_at_unix: Number(src.updated_at_unix || 0),
    };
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

  // ==================== NOTION-STYLE VISUAL BLOCK ENGINE (ZERO DOM-XSS) ====================

  const NOTION_BLOCK_TYPES = Object.freeze([
    { type: "heading1", label: "Heading 1", icon: "graduation-cap" },
    { type: "heading2", label: "Heading 2", icon: "graduation-cap" },
    { type: "heading3", label: "Heading 3", icon: "graduation-cap" },
    { type: "paragraph", label: "Text", icon: "edit" },
    { type: "callout", label: "Callout", icon: "lightbulb" },
    { type: "quote", label: "Quote", icon: "book" },
    { type: "bullet_list", label: "Bullet List", icon: "list" },
    { type: "numbered_list", label: "Numbered List", icon: "list" },
    { type: "checklist", label: "Checklist", icon: "checklist" },
    { type: "code", label: "Code Block", icon: "file" },
    { type: "divider", label: "Divider", icon: "menu" },
  ]);

  let nextNotionBlockId = 1;

  function createNotionBlock(type, overrides) {
    const src = overrides && typeof overrides === "object" ? overrides : {};
    const t = type || "paragraph";
    const id = src.id || "nblk_" + String(nextNotionBlockId++);
    if (t === "callout") {
      const tone = src.tone === "warning" || src.tone === "note" ? src.tone : "tip";
      return { id, type: "callout", tone, text: String(src.text || "") };
    }
    if (t === "checklist") {
      const items =
        Array.isArray(src.items) && src.items.length > 0
          ? src.items.map(function (it) {
              return { checked: Boolean(it && it.checked), text: String((it && it.text) || "") };
            })
          : [{ checked: false, text: "" }];
      return { id, type: "checklist", items };
    }
    if (t === "code") {
      return { id, type: "code", lang: String(src.lang || ""), text: String(src.text || "") };
    }
    if (t === "divider") {
      return { id, type: "divider", text: "" };
    }
    return { id, type: t, text: String(src.text || "") };
  }

  function sanitizeImportedMarkdown(rawMarkdown) {
    let clean = String(rawMarkdown || "").replace(/\r\n?/g, "\n");
    const blockTagRe = /<(script|style|iframe|svg|object|embed)\b[\s\S]*?<\/\1\s*>/gi;
    const anyTagRe = /<\/?[a-zA-Z!][^>]*>/g;
    const unclosedDangerTagRe =
      /<(?:script|style|iframe|svg|object|embed|img|video|audio|form|meta|link|base|math|html|body|a[\s/])[^\n]*/gi;
    const unsafeLinkRe = new RegExp("\\]\\(\\s*(?:" + "java" + "script|vb" + "script|data)\\s*:[^)]*\\)", "gi");
    const bareScriptSchemeRe = new RegExp("(?:" + "java" + "script|vb" + "script)\\s*:", "gi");
    const dangerousDataUriRe = /data:\s*(?:text\/|image\/|application\/|audio\/|video\/|,|;|base64)[^\s)\]"']*/gi;
    const inlineHandlerRe = /(^|[^a-z0-9])on[a-z]+\s*=/gi;

    for (let pass = 0; pass < 10; pass += 1) {
      const prev = clean;
      clean = clean.replace(blockTagRe, "");
      clean = clean.replace(anyTagRe, "");
      clean = clean.replace(unclosedDangerTagRe, "");
      clean = clean.replace(unsafeLinkRe, "](#blocked)");
      clean = clean.replace(bareScriptSchemeRe, "");
      clean = clean.replace(dangerousDataUriRe, "");
      clean = clean.replace(inlineHandlerRe, "$1");
      if (clean === prev) break;
    }
    return clean.trim();
  }

  function markdownToNotionBlocks(markdownText) {
    const lines = String(markdownText || "").replace(/\r\n?/g, "\n").split("\n");
    const blocks = [];
    let i = 0;

    while (i < lines.length) {
      const trimmed = lines[i].trim();
      if (!trimmed) {
        i += 1;
        continue;
      }

      if (trimmed.startsWith("```")) {
        const lang = trimmed.slice(3).trim();
        const codeLines = [];
        i += 1;
        while (i < lines.length && !lines[i].trim().startsWith("```")) {
          codeLines.push(lines[i]);
          i += 1;
        }
        if (i < lines.length) i += 1;
        blocks.push(createNotionBlock("code", { lang, text: codeLines.join("\n") }));
        continue;
      }

      if (/^(?:---|\*\*\*|___)\s*$/.test(trimmed)) {
        blocks.push(createNotionBlock("divider"));
        i += 1;
        continue;
      }

      const hMatch = trimmed.match(/^(#{1,3})\s+(.+)$/);
      if (hMatch) {
        blocks.push(createNotionBlock("heading" + String(hMatch[1].length), { text: hMatch[2].trim() }));
        i += 1;
        continue;
      }

      if (trimmed.startsWith(">")) {
        const quoteLines = [];
        while (i < lines.length && lines[i].trim().startsWith(">")) {
          quoteLines.push(lines[i].trim().replace(/^>\s?/, ""));
          i += 1;
        }
        const calloutMatch = quoteLines[0] && quoteLines[0].match(/^\[!(TIP|NOTE|WARNING|IMPORTANT|CAUTION)\]\s*(.*)$/i);
        if (calloutMatch) {
          const rawTone = calloutMatch[1].toLowerCase();
          const tone =
            rawTone === "warning" || rawTone === "caution"
              ? "warning"
              : rawTone === "note"
                ? "note"
                : "tip";
          const rest = calloutMatch[2] ? [calloutMatch[2]].concat(quoteLines.slice(1)) : quoteLines.slice(1);
          blocks.push(createNotionBlock("callout", { tone, text: rest.join("\n").trim() }));
        } else {
          blocks.push(createNotionBlock("quote", { text: quoteLines.join("\n").trim() }));
        }
        continue;
      }

      if (/^[-*]\s+\[[ xX]\]\s+/.test(trimmed)) {
        const items = [];
        while (i < lines.length) {
          const cm = lines[i].trim().match(/^[-*]\s+\[([ xX])\]\s+(.*)$/);
          if (!cm) break;
          items.push({ checked: cm[1].toLowerCase() === "x", text: cm[2] });
          i += 1;
        }
        blocks.push(createNotionBlock("checklist", { items }));
        continue;
      }

      if (/^[-*]\s+/.test(trimmed)) {
        const items = [];
        while (i < lines.length) {
          const bm = lines[i].trim().match(/^[-*]\s+(.*)$/);
          if (!bm || /^\[[ xX]\]\s+/.test(bm[1])) break;
          items.push(bm[1]);
          i += 1;
        }
        blocks.push(createNotionBlock("bullet_list", { text: items.join("\n") }));
        continue;
      }

      if (/^\d+\.\s+/.test(trimmed)) {
        const items = [];
        while (i < lines.length) {
          const nm = lines[i].trim().match(/^\d+\.\s+(.*)$/);
          if (!nm) break;
          items.push(nm[1]);
          i += 1;
        }
        blocks.push(createNotionBlock("numbered_list", { text: items.join("\n") }));
        continue;
      }

      const paraLines = [];
      while (i < lines.length) {
        const cur = lines[i].trim();
        if (
          !cur ||
          cur.startsWith("```") ||
          cur.startsWith(">") ||
          /^(#{1,3})\s+/.test(cur) ||
          /^(?:---|\*\*\*|___)\s*$/.test(cur) ||
          /^[-*]\s+/.test(cur) ||
          /^\d+\.\s+/.test(cur)
        ) {
          break;
        }
        paraLines.push(lines[i]);
        i += 1;
      }
      blocks.push(createNotionBlock("paragraph", { text: paraLines.join("\n").trim() }));
    }

    if (blocks.length === 0) {
      blocks.push(createNotionBlock("paragraph", { text: "" }));
    }
    return blocks;
  }

  function notionBlocksToMarkdown(blocks) {
    if (!Array.isArray(blocks) || blocks.length === 0) return "";
    const chunks = [];
    for (let i = 0; i < blocks.length; i += 1) {
      const blk = blocks[i];
      if (!blk || !blk.type) continue;
      if (blk.type === "heading1") {
        const t = String(blk.text || "").trim();
        if (t) chunks.push("# " + t);
      } else if (blk.type === "heading2") {
        const t = String(blk.text || "").trim();
        if (t) chunks.push("## " + t);
      } else if (blk.type === "heading3") {
        const t = String(blk.text || "").trim();
        if (t) chunks.push("### " + t);
      } else if (blk.type === "callout") {
        const tag = blk.tone === "warning" ? "WARNING" : blk.tone === "note" ? "NOTE" : "TIP";
        const bodyLines = String(blk.text || "").split("\n");
        chunks.push(["> [!" + tag + "]"].concat(bodyLines.map(function (l) { return "> " + l; })).join("\n"));
      } else if (blk.type === "quote") {
        const qLines = String(blk.text || "").split("\n");
        if (qLines.some(function (l) { return l.trim().length > 0; })) {
          chunks.push(qLines.map(function (l) { return "> " + l; }).join("\n"));
        }
      } else if (blk.type === "bullet_list") {
        const lines = String(blk.text || "").split("\n").map(function (l) { return l.trim(); }).filter(Boolean);
        if (lines.length > 0) chunks.push(lines.map(function (l) { return "- " + l; }).join("\n"));
      } else if (blk.type === "numbered_list") {
        const lines = String(blk.text || "").split("\n").map(function (l) { return l.trim(); }).filter(Boolean);
        if (lines.length > 0) {
          chunks.push(lines.map(function (l, idx) { return String(idx + 1) + ". " + l; }).join("\n"));
        }
      } else if (blk.type === "checklist") {
        const items = Array.isArray(blk.items) ? blk.items : [];
        const lines = items
          .filter(function (it) { return String((it && it.text) || "").trim().length > 0; })
          .map(function (it) { return "- [" + (it.checked ? "x" : " ") + "] " + String(it.text).trim(); });
        if (lines.length > 0) chunks.push(lines.join("\n"));
      } else if (blk.type === "code") {
        const lang = String(blk.lang || "").replace(/[^a-zA-Z0-9_-]/g, "");
        chunks.push("```" + lang + "\n" + String(blk.text || "") + "\n```");
      } else if (blk.type === "divider") {
        chunks.push("---");
      } else {
        const p = String(blk.text || "").trim();
        if (p) chunks.push(p);
      }
    }
    return chunks.join("\n\n");
  }

  function parseMarkdownImport(rawMarkdown, fileName) {
    const rawStr = String(rawMarkdown || "");
    const byteLen =
      typeof TextEncoder === "function" ? new TextEncoder().encode(rawStr).byteLength : rawStr.length;
    if (byteLen > MAX_MARKDOWN_IMPORT_BYTES) {
      throw new Error("Markdown file exceeds the 64 KB size limit.");
    }
    const clean = sanitizeImportedMarkdown(rawStr);
    const lines = clean.split("\n");
    let extractedTitle = "";
    let bodyLines = lines;
    const firstIdx = lines.findIndex(function (l) { return l.trim().length > 0; });
    if (firstIdx >= 0) {
      const m = lines[firstIdx].match(/^#\s+(.+)$/);
      if (m) {
        extractedTitle = sanitizeImportedMarkdown(m[1]).slice(0, 128).trim();
        bodyLines = lines.slice(firstIdx + 1);
      }
    }
    if (!extractedTitle && fileName) {
      const rawFileTitle = String(fileName)
        .replace(/\.[^.]+$/, "")
        .replace(/[-_]+/g, " ")
        .replace(/\b\w/g, function (c) { return c.toUpperCase(); });
      extractedTitle = sanitizeImportedMarkdown(rawFileTitle).slice(0, 128).trim();
    }
    const finalTitle = extractedTitle || "Imported Lesson";
    const blocks = markdownToNotionBlocks(bodyLines.join("\n"));
    const finalMarkdown = notionBlocksToMarkdown(blocks);

    const cleanCheck = detectRawHtmlOrScript(clean);
    const titleCheck = detectRawHtmlOrScript(finalTitle);
    const mdCheck = detectRawHtmlOrScript(finalMarkdown);
    if (!cleanCheck.ok || !titleCheck.ok || !mdCheck.ok) {
      throw new Error(
        (!cleanCheck.ok ? cleanCheck.reason : !mdCheck.ok ? mdCheck.reason : titleCheck.reason) ||
          "Imported Markdown contains disallowed HTML or script content.",
      );
    }

    const hadUnsafeHtml = clean !== rawStr.replace(/\r\n?/g, "\n").trim();
    return {
      title: finalTitle,
      blocks,
      markdown: finalMarkdown,
      hadUnsafeHtml,
    };
  }

  function renderRichInlineNodes(lineText) {
    const source = String(lineText || "");
    const nodes = [];
    const tokenRe = /(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`)/g;
    let lastIndex = 0;
    let match;
    while ((match = tokenRe.exec(source)) !== null) {
      if (match.index > lastIndex) {
        nodes.push(document.createTextNode(source.slice(lastIndex, match.index)));
      }
      const tok = match[0];
      if (tok.startsWith("**") && tok.endsWith("**") && tok.length > 4) {
        nodes.push(el("strong", { text: tok.slice(2, -2) }));
      } else if (tok.startsWith("*") && tok.endsWith("*") && tok.length > 2) {
        nodes.push(el("em", { text: tok.slice(1, -1) }));
      } else if (tok.startsWith("`") && tok.endsWith("`") && tok.length > 2) {
        nodes.push(el("code", { className: "inline-code", text: tok.slice(1, -1) }));
      } else {
        nodes.push(document.createTextNode(tok));
      }
      lastIndex = match.index + tok.length;
    }
    if (lastIndex < source.length) {
      nodes.push(document.createTextNode(source.slice(lastIndex)));
    }
    return nodes;
  }

  function renderNotionBlocksPreview(container, blocks) {
    if (!container) return;
    const list = Array.isArray(blocks) ? blocks : [];
    const rendered = [];
    for (let i = 0; i < list.length; i += 1) {
      const b = list[i];
      if (!b || !b.type) continue;
      if (b.type === "heading1" && String(b.text || "").trim()) {
        rendered.push(el("h1", { text: b.text.trim() }));
      } else if (b.type === "heading2" && String(b.text || "").trim()) {
        rendered.push(el("h2", { text: b.text.trim() }));
      } else if (b.type === "heading3" && String(b.text || "").trim()) {
        rendered.push(el("h3", { text: b.text.trim() }));
      } else if (b.type === "callout" && String(b.text || "").trim()) {
        const toneCls =
          b.tone === "warning"
            ? "notion-callout notion-callout-warning"
            : b.tone === "note"
              ? "notion-callout notion-callout-note"
              : "notion-callout notion-callout-tip";
        const toneTitle = b.tone === "warning" ? "Warning" : b.tone === "note" ? "Note" : "Tip";
        const toneIcon = b.tone === "warning" ? "warning" : b.tone === "note" ? "info" : "lightbulb";
        rendered.push(
          el("div", { className: toneCls }, [
            el("div", { className: "toggle-title" }, [iconEl(toneIcon, "icon-sm"), toneTitle]),
            el("p", null, renderRichInlineNodes(b.text.trim())),
          ]),
        );
      } else if (b.type === "quote" && String(b.text || "").trim()) {
        rendered.push(el("blockquote", null, renderRichInlineNodes(b.text.trim())));
      } else if (b.type === "bullet_list") {
        const items = String(b.text || "").split("\n").map(function (l) { return l.trim(); }).filter(Boolean);
        if (items.length > 0) {
          rendered.push(el("ul", null, items.map(function (it) { return el("li", null, renderRichInlineNodes(it)); })));
        }
      } else if (b.type === "numbered_list") {
        const items = String(b.text || "").split("\n").map(function (l) { return l.trim(); }).filter(Boolean);
        if (items.length > 0) {
          rendered.push(el("ol", null, items.map(function (it) { return el("li", null, renderRichInlineNodes(it)); })));
        }
      } else if (b.type === "checklist") {
        const items = (Array.isArray(b.items) ? b.items : []).filter(function (it) {
          return String((it && it.text) || "").trim().length > 0;
        });
        if (items.length > 0) {
          rendered.push(
            el(
              "div",
              { className: "notion-checklist-rows" },
              items.map(function (it) {
                return el("div", { className: "notion-check-row" }, [
                  iconEl(it.checked ? "check-circle" : "checklist", "icon-sm"),
                  el("span", null, renderRichInlineNodes(it.text.trim())),
                ]);
              }),
            ),
          );
        }
      } else if (b.type === "code" && String(b.text || "").trim()) {
        rendered.push(el("pre", null, el("code", { text: b.text })));
      } else if (b.type === "divider") {
        rendered.push(el("hr", { className: "notion-divider-line" }));
      } else if (String(b.text || "").trim()) {
        rendered.push(el("p", null, renderRichInlineNodes(b.text.trim())));
      }
    }
    if (rendered.length === 0) {
      rendered.push(el("p", { className: "md-preview-empty", text: "Start adding blocks to see how learners will read this lesson." }));
    }
    container.replaceChildren(...rendered);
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
    if (rawQuestions.length > CLASSROOM_QUIZ_MAX_QUESTIONS) {
      throw new Error(
        "A lesson quiz can have at most " +
          String(CLASSROOM_QUIZ_MAX_QUESTIONS) +
          " questions (found " +
          String(rawQuestions.length) +
          ").",
      );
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

    const rawCover =
      src.cover_image_url !== undefined
        ? src.cover_image_url
        : src.coverImageUrl !== undefined
          ? src.coverImageUrl
          : src.coverImage;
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
      selectedPresetSrc: null,
      coverUploading: false,
      coverUploadedSuccess: false,
      coverError: null,
      coverUploadSeq: 0,
      allowedRoles: new Set(["neighbor", "verified_merchant"]),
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

  // ==================== SLICE 3 PURE NORMALIZERS, VALIDATORS & GOVERNANCE BUILDERS ====================

  const SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];

  function sha256HexSync(utf8Text) {
    const src = new TextEncoder().encode(String(utf8Text || ""));
    const bitLen = src.length * 8;
    const padLen = ((src.length + 9 + 63) >> 6) << 6;
    const buf = new Uint8Array(padLen);
    buf.set(src);
    buf[src.length] = 0x80;
    const view = new DataView(buf.buffer);
    view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(padLen - 4, bitLen >>> 0, false);

    let h0 = 0x6a09e667;
    let h1 = 0xbb67ae85;
    let h2 = 0x3c6ef372;
    let h3 = 0xa54ff53a;
    let h4 = 0x510e527f;
    let h5 = 0x9b05688c;
    let h6 = 0x1f83d9ab;
    let h7 = 0x5be0cd19;
    const w = new Int32Array(64);

    for (let offset = 0; offset < padLen; offset += 64) {
      for (let i = 0; i < 16; i += 1) {
        w[i] = view.getInt32(offset + i * 4, false);
      }
      for (let i = 16; i < 64; i += 1) {
        const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
        const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      let a = h0;
      let b = h1;
      let c = h2;
      let d = h3;
      let e = h4;
      let f = h5;
      let g = h6;
      let h = h7;
      for (let i = 0; i < 64; i += 1) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) | 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) | 0;
        h = g;
        g = f;
        f = e;
        e = (d + temp1) | 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) | 0;
      }
      h0 = (h0 + a) | 0;
      h1 = (h1 + b) | 0;
      h2 = (h2 + c) | 0;
      h3 = (h3 + d) | 0;
      h4 = (h4 + e) | 0;
      h5 = (h5 + f) | 0;
      h6 = (h6 + g) | 0;
      h7 = (h7 + h) | 0;
    }

    return [h0, h1, h2, h3, h4, h5, h6, h7]
      .map(function (v) {
        return (v >>> 0).toString(16).padStart(8, "0");
      })
      .join("");
  }

  function computeCreatorSlugTag(creatorPubkey) {
    const clean = String(creatorPubkey || "").trim().toLowerCase();
    if (!HEX64_RE.test(clean)) return "";
    return sha256HexSync("kijiji:group-owner:v1:" + clean).slice(0, 20);
  }

  function normalizeGroupSlugPrefix(raw) {
    let s = String(raw || "").trim().toLowerCase();
    if (s.startsWith("#")) s = s.slice(1);
    if (s.startsWith("group-")) s = s.slice(6);
    let prefix = "";
    let prevDash = false;
    for (let i = 0; i < s.length; i += 1) {
      const ch = s[i];
      if ((ch >= "a" && ch <= "z") || (ch >= "0" && ch <= "9")) {
        prefix += ch;
        prevDash = false;
      } else if (prefix.length > 0 && !prevDash) {
        prefix += "-";
        prevDash = true;
      }
      if (prefix.length >= 11) break;
    }
    while (prefix.endsWith("-")) {
      prefix = prefix.slice(0, -1);
    }
    return prefix || "c";
  }

  function isValidMemberGroupSlug(rawSlug) {
    if (typeof rawSlug !== "string") return false;
    const ch = rawSlug.startsWith("#") ? rawSlug.slice(1) : rawSlug;
    if (ch.length < 8 || ch.length > 38) return false;
    if (RESERVED_OFFICIAL_CHANNEL_SLUGS.has(ch) || ch.startsWith("classroom-")) return false;
    if (!ch.startsWith("group-")) return false;
    const suffix = ch.slice(6);
    if (suffix.length < 2 || suffix.length > 32 || suffix.includes("--") || suffix.endsWith("-")) {
      return false;
    }
    return MEMBER_GROUP_SUFFIX_RE.test(suffix);
  }

  function buildOfficialGroupSlugPreview(rawInput, creatorPubkey) {
    const prefix = normalizeGroupSlugPrefix(rawInput);
    const tag = computeCreatorSlugTag(creatorPubkey);
    if (!tag) return "group-" + prefix + "-<creator_tag>";
    return "group-" + prefix + "-" + tag;
  }

  function hasForbiddenControlOrBidi(text, allowNewlines) {
    const s = String(text || "");
    for (let i = 0; i < s.length; i += 1) {
      const code = s.charCodeAt(i);
      if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
        if (allowNewlines && (code === 0x0a || code === 0x0d || code === 0x09)) {
          continue;
        }
        return true;
      }
      if (
        (code >= 0x200b && code <= 0x200f) ||
        (code >= 0x202a && code <= 0x202e) ||
        (code >= 0x2066 && code <= 0x2069) ||
        code === 0xfeff
      ) {
        return true;
      }
    }
    return false;
  }

  function containsGpsPattern(text) {
    const lower = String(text || "").toLowerCase();
    if (
      lower.includes("geo:") ||
      lower.includes("maps.google.com") ||
      lower.includes("goo.gl/maps") ||
      lower.includes("openstreetmap.org")
    ) {
      return true;
    }
    const parts = lower.split(",");
    for (let i = 0; i + 1 < parts.length; i += 1) {
      const leftMatches = parts[i].match(/-?\d+\.\d+/g);
      const rightMatch = parts[i + 1].match(/^\s*(-?\d+\.\d+)/);
      if (leftMatches && leftMatches.length > 0 && rightMatch) {
        const lat = Number(leftMatches[leftMatches.length - 1]);
        const lon = Number(rightMatch[1]);
        if (Number.isFinite(lat) && Number.isFinite(lon) && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180) {
          return true;
        }
      }
    }
    return false;
  }

  function validateSingleMarketCategory(raw) {
    const rawStr = String(raw ?? "");
    if (containsGpsPattern(rawStr)) {
      return { ok: false, reason: "GPS coordinates or map URLs are not allowed in market categories." };
    }
    if (hasForbiddenControlOrBidi(rawStr, false)) {
      return { ok: false, reason: "Control or invisible Unicode characters are not allowed in market categories." };
    }
    if (rawStr.includes("<") || rawStr.includes(">") || !detectRawHtmlOrScript(rawStr).ok) {
      return { ok: false, reason: "HTML or angle brackets are not allowed in market categories." };
    }
    const trimmed = rawStr.trim();
    const charCount = Array.from(trimmed).length;
    if (charCount < 2 || charCount > 32 || Array.from(rawStr).length > 32) {
      return { ok: false, reason: "Each market category must be 2 to 32 characters." };
    }
    const lower = trimmed.toLowerCase();
    for (let i = 0; i < RESERVED_MARKET_CATEGORY_KEYWORDS.length; i += 1) {
      if (lower.includes(RESERVED_MARKET_CATEGORY_KEYWORDS[i])) {
        return {
          ok: false,
          reason:
            'Market categories cannot contain reserved trust/governance keywords ("' +
            RESERVED_MARKET_CATEGORY_KEYWORDS[i] +
            '").',
        };
      }
    }
    return { ok: true, value: trimmed };
  }

  function validateMarketCategories(rawList) {
    if (!Array.isArray(rawList) || rawList.length < MARKET_CATEGORIES_MIN || rawList.length > MARKET_CATEGORIES_MAX) {
      return { ok: false, reason: "Provide between 1 and 20 unique market categories." };
    }
    const out = [];
    const seen = new Set();
    for (let i = 0; i < rawList.length; i += 1) {
      const check = validateSingleMarketCategory(rawList[i]);
      if (!check.ok) return check;
      const key = check.value.toLowerCase();
      if (seen.has(key)) {
        return { ok: false, reason: 'Duplicate category "' + check.value + '" is not allowed.' };
      }
      seen.add(key);
      out.push(check.value);
    }
    return { ok: true, categories: out };
  }

  function normalizeCommunityProfile(raw) {
    const src = raw && typeof raw === "object" ? raw : {};
    const parsedAvatar = parseBlossomCoverUrl(src.avatar_image_url);
    const parsedBanner = parseBlossomCoverUrl(src.banner_image_url);
    const rawCats = Array.isArray(src.market_categories)
      ? src.market_categories.map(function (c) { return String(c || "").trim(); }).filter(Boolean)
      : [];
    const categories = rawCats.length > 0 ? rawCats.slice(0, MARKET_CATEGORIES_MAX) : DEFAULT_MARKET_CATEGORIES.slice();
    const pinned = Array.isArray(src.pinned_announcement_ids)
      ? src.pinned_announcement_ids
          .map(function (id) { return String(id || "").trim().toLowerCase(); })
          .filter(function (id) { return HEX64_RE.test(id); })
          .slice(0, 2)
      : [];
    return {
      display_name: String(src.display_name || "Kijiji Community").trim() || "Kijiji Community",
      description: String(src.description || ""),
      welcome_message: String(src.welcome_message || ""),
      contact: String(src.contact || ""),
      default_language: String(src.default_language || "en").trim() || "en",
      default_currency: String(src.default_currency || "KES").trim().toUpperCase() || "KES",
      tourist_can_post_general: Boolean(src.tourist_can_post_general),
      market_categories: categories,
      avatar_image_url: parsedAvatar ? parsedAvatar.url : null,
      banner_image_url: parsedBanner ? parsedBanner.url : null,
      pinned_announcement_ids: pinned,
      updated_by_pubkey: src.updated_by_pubkey ? String(src.updated_by_pubkey).toLowerCase() : null,
      updated_at_unix: typeof src.updated_at_unix === "number" ? src.updated_at_unix : null,
    };
  }

  function normalizeGovernanceSignRequest(item) {
    const src = item && typeof item === "object" ? item : {};
    const kind = Number(src.kind) === 30078 ? 30078 : 1;
    return {
      req_id: String(src.req_id || ""),
      kind,
      target_slug: String(src.target_slug || ""),
      summary_label: String(src.summary_label || ""),
      tags: Array.isArray(src.tags) ? src.tags : [],
      content: String(src.content || ""),
      pin_after_publish: kind === 1 ? Boolean(src.pin_after_publish) : false,
      created_at_unix: Number(src.created_at_unix || 0),
      expires_at_unix: Number(src.expires_at_unix || 0),
    };
  }

  function normalizeAdminTownsquare(res) {
    const payload = res && typeof res === "object" ? res : {};
    const pinned = Array.isArray(payload.pinned_announcement_ids)
      ? payload.pinned_announcement_ids
          .map(function (id) { return String(id || "").trim().toLowerCase(); })
          .filter(function (id) { return HEX64_RE.test(id); })
          .slice(0, 2)
      : [];
    const pinnedSet = new Set(pinned);
    const announcements = (Array.isArray(payload.announcements) ? payload.announcements : []).map(function (a) {
      const s = a && typeof a === "object" ? a : {};
      const evId = String(s.event_id || "").toLowerCase();
      return {
        event_id: evId,
        pubkey: String(s.pubkey || "").toLowerCase(),
        author_display_name: sanitizeOptionalString(s.author_display_name),
        author_handle: sanitizeOptionalString(s.author_handle),
        author_avatar_sha256: sanitizeOptionalHex64(s.author_avatar_sha256),
        created_at: Number(s.created_at || 0),
        content: String(s.content || ""),
        is_pinned: Boolean(s.is_pinned || pinnedSet.has(evId)),
      };
    });
    const reportedPosts = (Array.isArray(payload.reported_posts) ? payload.reported_posts : []).map(function (r) {
      const s = r && typeof r === "object" ? r : {};
      return {
        event_id: String(s.event_id || "").toLowerCase(),
        kind: Number(s.kind || 1),
        pubkey: String(s.pubkey || "").toLowerCase(),
        author_display_name: sanitizeOptionalString(s.author_display_name),
        author_handle: sanitizeOptionalString(s.author_handle),
        author_avatar_sha256: sanitizeOptionalHex64(s.author_avatar_sha256),
        created_at: Number(s.created_at || 0),
        channel_scope: s.channel_scope ? String(s.channel_scope) : "general",
        content_preview: String(s.content_preview || ""),
        report_count: Math.max(0, Number(s.report_count || 0)),
        categories: Array.isArray(s.categories)
          ? s.categories.map(function (c) { return String(c || "").toLowerCase(); }).filter(Boolean)
          : [],
        latest_report_at_unix: Number(s.latest_report_at_unix || 0),
      };
    });
    const recentPosts = (Array.isArray(payload.recent_posts) ? payload.recent_posts : []).map(function (p) {
      const s = p && typeof p === "object" ? p : {};
      return {
        event_id: String(s.event_id || "").toLowerCase(),
        kind: Number(s.kind || 1),
        pubkey: String(s.pubkey || "").toLowerCase(),
        author_display_name: sanitizeOptionalString(s.author_display_name),
        author_handle: sanitizeOptionalString(s.author_handle),
        author_avatar_sha256: sanitizeOptionalHex64(s.author_avatar_sha256),
        created_at: Number(s.created_at || 0),
        channel_scope: s.channel_scope ? String(s.channel_scope) : "general",
        content_preview: String(s.content_preview || ""),
        report_count: Math.max(0, Number(s.report_count || 0)),
      };
    });
    const pendingReqs = (Array.isArray(payload.pending_sign_requests) ? payload.pending_sign_requests : []).map(
      normalizeGovernanceSignRequest,
    );
    return {
      tourist_can_post_general: Boolean(payload.tourist_can_post_general),
      pinned_announcement_ids: pinned,
      announcements,
      reported_posts: reportedPosts,
      recent_posts: recentPosts,
      pending_sign_requests: pendingReqs,
      encrypted_reports_notice:
        typeof payload.encrypted_reports_notice === "string" && payload.encrypted_reports_notice.trim()
          ? payload.encrypted_reports_notice.trim()
          : DEFAULT_ENCRYPTED_REPORTS_NOTICE,
    };
  }

  function normalizeAdminChats(res) {
    const payload = res && typeof res === "object" ? res : {};
    const officialChannels = (Array.isArray(payload.official_channels) ? payload.official_channels : []).map(function (ch) {
      const s = ch && typeof ch === "object" ? ch : {};
      return {
        slug: String(s.slug || ""),
        label: String(s.label || s.slug || ""),
        allowed_summary: String(s.allowed_summary || ""),
        message_count: Math.max(0, Number(s.message_count || 0)),
      };
    });
    const communityGroups = (Array.isArray(payload.community_groups) ? payload.community_groups : []).map(function (g) {
      const s = g && typeof g === "object" ? g : {};
      const modeRaw = String(s.access_mode || "open_community").trim().toLowerCase();
      return {
        slug: String(s.slug || ""),
        name: String(s.name || s.slug || "Community Group"),
        description: String(s.description || ""),
        access_mode: modeRaw === "invite_only" ? "invite_only" : "open_community",
        creator_pubkey: String(s.creator_pubkey || "").toLowerCase(),
        creator_display_name: sanitizeOptionalString(s.creator_display_name),
        creator_handle: sanitizeOptionalString(s.creator_handle),
        creator_avatar_sha256: sanitizeOptionalHex64(s.creator_avatar_sha256),
        member_count: Math.max(0, Number(s.member_count || 0)),
        message_count: Math.max(0, Number(s.message_count || 0)),
        is_archived: Boolean(s.is_archived),
        archived_reason: s.archived_reason ? String(s.archived_reason) : null,
        created_at_unix: Number(s.created_at_unix || 0),
        updated_at_unix: Number(s.updated_at_unix || 0),
      };
    });
    const pendingReqs = (Array.isArray(payload.pending_sign_requests) ? payload.pending_sign_requests : []).map(
      normalizeGovernanceSignRequest,
    );
    return {
      official_channels: officialChannels,
      community_groups: communityGroups,
      pending_sign_requests: pendingReqs,
      e2ee_boundary_notice:
        typeof payload.e2ee_boundary_notice === "string" && payload.e2ee_boundary_notice.trim()
          ? payload.e2ee_boundary_notice.trim()
          : DEFAULT_E2EE_BOUNDARY_NOTICE,
    };
  }

  function normalizeGroupMessage(item) {
    const s = item && typeof item === "object" ? item : {};
    const parsedImg = parseBlossomCoverUrl(s.image_url);
    return {
      event_id: String(s.event_id || "").toLowerCase(),
      pubkey: String(s.pubkey || "").toLowerCase(),
      author_display_name: sanitizeOptionalString(s.author_display_name),
      author_handle: sanitizeOptionalString(s.author_handle),
      author_avatar_sha256: sanitizeOptionalHex64(s.author_avatar_sha256),
      created_at: Number(s.created_at || 0),
      content: String(s.content || ""),
      image_url: parsedImg ? parsedImg.url : null,
    };
  }

  function buildAnnouncementEventDraft(input) {
    const src = input && typeof input === "object" ? input : {};
    const content = String(src.content || "").trim();
    if (!content) {
      throw new Error("Announcement message cannot be empty.");
    }
    const byteLen = new TextEncoder().encode(content).byteLength;
    if (byteLen > 4096) {
      throw new Error("Announcement message must be 4,096 bytes or smaller.");
    }
    if (hasForbiddenControlOrBidi(content, true)) {
      throw new Error("Control or invisible BiDi characters are not allowed in announcements.");
    }
    if (containsGpsPattern(content)) {
      throw new Error("GPS coordinates or map URLs are not allowed in announcements (Zero-GPS policy).");
    }
    const htmlCheck = detectRawHtmlOrScript(content);
    if (!htmlCheck.ok) {
      throw new Error("Announcement body: " + htmlCheck.reason);
    }

    const createdAt =
      typeof src.createdAt === "number" && Number.isFinite(src.createdAt) && src.createdAt > 0
        ? Math.trunc(src.createdAt)
        : Math.floor(Date.now() / 1000);
    const firstLine = content.split("\n")[0] || "Community Announcement";
    const summaryLabel = sanitizeSummaryLabel("Announcement: ", firstLine, "announcements");

    return {
      event: {
        kind: 1,
        created_at: createdAt,
        tags: [
          ["-"],
          ["h", "announcements"],
          ["t", "announcement"],
        ],
        content,
      },
      summary_label: summaryLabel,
      pin_after_publish: Boolean(src.pin),
    };
  }

  function buildOfficialGroupEventDraft(input) {
    const src = input && typeof input === "object" ? input : {};
    const name = String(src.name || "").trim();
    if (!name || Array.from(name).length > 64) {
      throw new Error("Group name is required (1 to 64 characters).");
    }
    const description = String(src.description || "").replace(/\r?\n+/g, " ").trim();
    if (Array.from(description).length > 280) {
      throw new Error("Group description must be at most 280 characters.");
    }
    for (const [label, val] of [
      ["Group name", name],
      ["Group description", description],
    ]) {
      if (hasForbiddenControlOrBidi(val, false)) {
        throw new Error(label + " cannot contain control or invisible Unicode characters.");
      }
      if (containsGpsPattern(val)) {
        throw new Error(label + " cannot contain GPS coordinates or map URLs (Zero-GPS policy).");
      }
      if (val.includes("<") || val.includes(">") || !detectRawHtmlOrScript(val).ok) {
        throw new Error(label + " cannot contain raw HTML or script tags.");
      }
    }

    const creatorPubkey = String(src.creatorPubkey || "").trim().toLowerCase();
    if (!HEX64_RE.test(creatorPubkey)) {
      throw new Error("A valid 64-character steward public key is required to create an official group.");
    }

    const rawMode = String(src.accessMode ?? src.access_mode ?? "open_community").trim().toLowerCase();
    let accessMode;
    if (rawMode === "open" || rawMode === "open_community") {
      accessMode = "open_community";
    } else if (rawMode === "invite_only") {
      accessMode = "invite_only";
    } else {
      throw new Error('Access mode must be "open_community" or "invite_only".');
    }

    const slugSeed = String(src.slugPrefix ?? src.slug ?? "").trim() || name;
    const prefix = normalizeGroupSlugPrefix(slugSeed);
    const creatorTag = computeCreatorSlugTag(creatorPubkey);
    const slug = "group-" + prefix + "-" + creatorTag;
    if (!isValidMemberGroupSlug(slug)) {
      throw new Error("Derived group slug is invalid: " + slug);
    }

    const createdAt =
      typeof src.createdAt === "number" && Number.isFinite(src.createdAt) && src.createdAt > 0
        ? Math.trunc(src.createdAt)
        : Math.floor(Date.now() / 1000);

    const payloadObj = {
      slug,
      name,
      description,
      access_mode: accessMode,
      archived: false,
      creator_pubkey: creatorPubkey,
      member_pubkeys: [creatorPubkey],
      updated_at_unix: createdAt,
    };

    const summaryLabel = sanitizeSummaryLabel("Group: ", name, slug);

    return {
      event: {
        kind: 30078,
        created_at: createdAt,
        tags: [
          ["-"],
          ["d", "kijiji/group/" + slug + "/" + creatorPubkey],
        ],
        content: JSON.stringify(payloadObj),
      },
      slug,
      summary_label: summaryLabel,
      pin_after_publish: false,
    };
  }

  function filterGovernanceSignRequestsForTab(requests, tab) {
    const list = Array.isArray(requests) ? requests : [];
    const expectedKind = tab === "townsquare" ? 1 : tab === "chats" ? 30078 : null;
    if (expectedKind === null) return [];
    return list.filter(function (req) {
      return req && Number(req.kind) === expectedKind;
    });
  }

  function makeBlankGroupDraft() {
    return {
      name: "",
      slugPrefix: "",
      slugTouched: false,
      description: "",
      accessMode: "open_community",
    };
  }

  function formatTownsquareKindLabel(kind) {
    const k = Number(kind);
    if (k === 30402) return "Market Listing";
    if (k === 31922 || k === 31923) return "Community Event";
    return "Note";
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
      loginMethod: "qr", // "qr" | "nip07"
      activeTab: "home", // "home" | "map" | "merchants" | "classroom" | "members" | "audit"
      sidebarCollapsed: false,
      homeRefreshing: false,
      me: null,
      loginBanner: null,

      // QR login volatile RAM state (wall-clock + monotonic request seq, ADR-0006 §16.4)
      qrChallenge: null,
      qrStatusText: "Generating login QR code\u2026",
      qrError: null,
      qrSecondsLeft: 90,
      qrDeadlineMs: 0,
      qrRequestSeq: 0,
      qrLoading: false,
      qrPollTimer: null,
      qrTickTimer: null,
      nip07Busy: false,

      // Dialog / Drawer focus-trap & restore state
      lastDialogTriggerEl: null,
      activeDialogKey: null,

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
      drawerMapPicker: null,

      verifiedMerchants: [],
      osmExternalMerchants: [],
      merchantsLoaded: false,
      merchantFilter: "all",
      merchantSubTab: "verified", // "claims" | "verified" | "nearby"
      merchantSubTabTouched: false,
      merchantsShowLinkedOsm: false,
      merchantSearch: "",
      merchantDrawer: null, // null | { kind: "verified"|"nearby"|"claim"|"new_pin", ... }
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
      classroomSubTab: "courses", // legacy alias kept for pending polling
      classroomView: "gallery", // "gallery" | "wizard" | "studio" | "pending"
      wizardStep: 1, // 1 | 2 | 3
      activeCourseSlug: null,
      lessonEditorMode: "blocks", // "blocks" | "preview" | "quiz"
      lessonBlocks: [createNotionBlock("paragraph", { text: "" })],
      blockPaletteOpen: false,
      studioOrderDirty: false,
      courseCoverOverrides: {},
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

      // Slice 3: Community Profile, Townsquare Moderation & NIP-29 Group Chats (volatile RAM only)
      communityProfile: null,
      profileDraft: null,
      profileLoaded: false,
      profileLoading: false,
      profileSaving: false,
      profileCategoryInput: "",
      profileMediaCache: new Map(),
      profileMediaInFlight: new Map(),
      profileMediaFailed: new Set(),
      profileMediaEpoch: 0,
      profileMediaUploading: { avatar: false, banner: false },
      profileMediaError: { avatar: null, banner: null },
      profileMediaLocalPreview: { avatar: null, banner: null },
      profileMediaSeq: { avatar: 0, banner: 0 },

      townsquareLoaded: false,
      townsquareLoading: false,
      townsquarePolicySaving: false,
      townsquareTouristCanPost: false,
      townsquarePinnedIds: [],
      townsquareAnnouncements: [],
      townsquareReportedPosts: [],
      townsquareRecentPosts: [],
      townsquareEncryptedNotice: DEFAULT_ENCRYPTED_REPORTS_NOTICE,
      townsquareSearch: "",
      townsquareKindFilter: "all", // "all" | "1" | "30402" | "events"
      townsquareAnnouncementBody: "",
      townsquareAnnouncementPin: false,
      townsquarePublishing: false,
      townsquareActionTarget: null, // { type: "remove" | "dismiss", eventId, label }
      townsquareActionReason: "",
      townsquareActionBusy: false,

      chatsLoaded: false,
      chatsLoading: false,
      chatsOfficialChannels: [],
      chatsCommunityGroups: [],
      chatsE2eeNotice: DEFAULT_E2EE_BOUNDARY_NOTICE,
      chatsFilter: "all", // "all" | "active" | "archived"
      chatsSearch: "",
      chatsInspectSlug: null,
      chatsInspectMessages: [],
      chatsInspectLoading: false,
      chatsGroupAction: null, // { type: "archive" | "restore" | "remove_msg", targetId, slug, label }
      chatsGroupActionReason: "",
      chatsGroupActionBusy: false,
      chatsCreateModalOpen: false,
      chatsCreateDraft: makeBlankGroupDraft(),
      chatsPublishing: false,

      pendingGovernanceSignRequests: [],
      govSignPollTimer: null,
      govSignTickTimer: null,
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

    // Volatile RAM cache for same-origin Community Blossom avatars (<= 256 entries, ADR-0006 §16.2)
    const avatarCache = createVolatileAvatarCache(function (pubkey) {
      return api.fetchAdminAvatarDataUrl(pubkey);
    }, AVATAR_CACHE_MAX_ENTRIES);
    state.avatarDataUrlCache = avatarCache.dataMap;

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
      state.qrRequestSeq += 1;
      state.qrLoading = false;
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

    function stopGovSignPollTimers() {
      if (state.govSignPollTimer) {
        window.clearInterval(state.govSignPollTimer);
        state.govSignPollTimer = null;
      }
      if (state.govSignTickTimer) {
        window.clearInterval(state.govSignTickTimer);
        state.govSignTickTimer = null;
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
      if (state.drawerMapPicker) {
        state.drawerMapPicker.destroy();
        state.drawerMapPicker = null;
      }
    }

    function clearDashboardVolatileData() {
      stopSignPollTimers();
      stopGovSignPollTimers();
      destroyMapPickers();
      state.qrChallenge = null;
      state.qrDeadlineMs = 0;
      state.qrLoading = false;
      avatarCache.clear();
      state.avatarDataUrlCache.clear();
      state.mapConfig = null;
      state.mapDraft = null;
      state.lastSyncBanner = null;
      state.selectedMapPin = null;
      state.verifiedMerchants = [];
      state.osmExternalMerchants = [];
      state.merchantsLoaded = false;
      state.merchantSubTab = "verified";
      state.merchantSubTabTouched = false;
      state.merchantsShowLinkedOsm = false;
      state.merchantDrawer = null;
      state.lastDialogTriggerEl = null;
      state.activeDialogKey = null;
      state.storefrontFormOpen = false;
      state.storefrontDraft = null;
      state.linkingOsmId = null;
      state.linkingPubkey = "";
      state.linkingSaving = false;
      state.merchantSearch = "";
      state.confirmDeleteMerchant = null;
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
      state.classroomView = "gallery";
      state.wizardStep = 1;
      state.activeCourseSlug = null;
      state.lessonEditorMode = "blocks";
      state.lessonBlocks = [createNotionBlock("paragraph", { text: "" })];
      state.blockPaletteOpen = false;
      state.studioOrderDirty = false;
      state.courseCoverOverrides = {};
      state.courseDraft = makeBlankCourseDraft();
      state.lessonDraft = makeBlankLessonDraft();
      state.coverSessionEpoch += 1;
      state.coverPreviewCache.clear();
      state.coverPreviewInFlight.clear();
      state.coverPreviewFailed.clear();
      state.members = [];
      state.membersLoaded = false;
      state.memberSearch = "";
      state.memberStatusFilter = "all";
      state.editingRolesPubkey = null;
      state.editingRolesDraft = new Set();
      state.banningPubkey = null;
      state.banReasonDraft = "";
      state.invites = [];
      state.invitesLoaded = false;
      state.createdInvite = null;
      state.confirmRevokeInvite = null;
      state.auditEntries = [];
      state.auditLoaded = false;
      state.communityProfile = null;
      state.profileDraft = null;
      state.profileLoaded = false;
      state.profileLoading = false;
      state.profileSaving = false;
      state.profileCategoryInput = "";
      state.profileMediaEpoch += 1;
      state.profileMediaCache.clear();
      state.profileMediaInFlight.clear();
      state.profileMediaFailed.clear();
      state.profileMediaUploading = { avatar: false, banner: false };
      state.profileMediaError = { avatar: null, banner: null };
      state.profileMediaLocalPreview = { avatar: null, banner: null };
      state.profileMediaSeq = { avatar: 0, banner: 0 };
      state.townsquareLoaded = false;
      state.townsquareLoading = false;
      state.townsquarePolicySaving = false;
      state.townsquareTouristCanPost = false;
      state.townsquarePinnedIds = [];
      state.townsquareAnnouncements = [];
      state.townsquareReportedPosts = [];
      state.townsquareRecentPosts = [];
      state.townsquareEncryptedNotice = DEFAULT_ENCRYPTED_REPORTS_NOTICE;
      state.townsquareSearch = "";
      state.townsquareKindFilter = "all";
      state.townsquareAnnouncementBody = "";
      state.townsquareAnnouncementPin = false;
      state.townsquarePublishing = false;
      state.townsquareActionTarget = null;
      state.townsquareActionReason = "";
      state.townsquareActionBusy = false;
      state.chatsLoaded = false;
      state.chatsLoading = false;
      state.chatsOfficialChannels = [];
      state.chatsCommunityGroups = [];
      state.chatsE2eeNotice = DEFAULT_E2EE_BOUNDARY_NOTICE;
      state.chatsFilter = "all";
      state.chatsSearch = "";
      state.chatsInspectSlug = null;
      state.chatsInspectMessages = [];
      state.chatsInspectLoading = false;
      state.chatsGroupAction = null;
      state.chatsGroupActionReason = "";
      state.chatsGroupActionBusy = false;
      state.chatsCreateModalOpen = false;
      state.chatsCreateDraft = makeBlankGroupDraft();
      state.chatsPublishing = false;
      state.pendingGovernanceSignRequests = [];
      state.homeRefreshing = false;
      state.activeTab = "home";
      state.loginMethod = "qr";
    }

    window.addEventListener("pagehide", function () {
      stopQrTimers();
      clearDashboardVolatileData();
      state.me = null;
      appRoot.replaceChildren();
    });

    function captureDialogTrigger(triggerEl) {
      if (triggerEl && typeof triggerEl.focus === "function") {
        state.lastDialogTriggerEl = triggerEl;
      } else if (document.activeElement && typeof document.activeElement.focus === "function") {
        state.lastDialogTriggerEl = document.activeElement;
      }
    }

    function restoreDialogFocus() {
      const target = state.lastDialogTriggerEl;
      state.lastDialogTriggerEl = null;
      state.activeDialogKey = null;
      if (target && target.isConnected && typeof target.focus === "function") {
        window.setTimeout(function () {
          if (target.isConnected) target.focus();
        }, 0);
      }
    }

    function getFocusableElements(container) {
      if (!container || typeof container.querySelectorAll !== "function") return [];
      const selector =
        'button:not([disabled]), [href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])';
      const nodes = container.querySelectorAll(selector);
      const out = [];
      for (let i = 0; i < nodes.length; i += 1) {
        const n = nodes[i];
        if (!n.classList || (!n.classList.contains("is-hidden") && !n.classList.contains("sr-only"))) {
          out.push(n);
        }
      }
      return out;
    }

    function getActiveDialogSurface() {
      const dialogs = document.querySelectorAll('[role="dialog"][aria-modal="true"]');
      return dialogs.length > 0 ? dialogs[dialogs.length - 1] : null;
    }

    window.addEventListener("keydown", function (evt) {
      if (evt.key === "Escape") {
        if (state.shopInviteModal && !state.shopInviteModal.saving) {
          evt.preventDefault();
          closeShopInviteModal();
        } else if (state.chatsCreateModalOpen && !state.chatsPublishing) {
          evt.preventDefault();
          state.chatsCreateModalOpen = false;
          render();
          restoreDialogFocus();
        } else if (state.merchantDrawer && !state.merchantDrawer.saving) {
          evt.preventDefault();
          closeMerchantDrawer();
        }
        return;
      }
      if (evt.key === "Tab") {
        const dialog = getActiveDialogSurface();
        if (!dialog) return;
        const focusables = getFocusableElements(dialog);
        if (focusables.length === 0) {
          evt.preventDefault();
          if (typeof dialog.focus === "function") dialog.focus();
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const active = document.activeElement;
        if (evt.shiftKey) {
          if (active === first || !dialog.contains(active)) {
            evt.preventDefault();
            last.focus();
          }
        } else if (active === last || !dialog.contains(active)) {
          evt.preventDefault();
          first.focus();
        }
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
      const ownerOrBoard = isOwner || isBoardAdmin;
      const stewardFallback = ownerOrBoard || isModerator;
      const eligibleFallback = stewardFallback || isEducator;
      const classroomFallback = ownerOrBoard || isEducator;
      return {
        roles,
        isOwner,
        isBoardAdmin,
        isModerator,
        isEducator,
        canReadProfile:
          caps && typeof caps.profile_read === "boolean" ? Boolean(caps.profile_read) : eligibleFallback,
        canWriteProfile:
          caps && typeof caps.profile_write === "boolean" ? Boolean(caps.profile_write) : ownerOrBoard,
        canReadTownsquare:
          caps && typeof caps.townsquare_read === "boolean" ? Boolean(caps.townsquare_read) : stewardFallback,
        canModerateTownsquare:
          caps && typeof caps.townsquare_moderate === "boolean" ? Boolean(caps.townsquare_moderate) : stewardFallback,
        canPublishAnnouncements:
          caps && typeof caps.townsquare_announcements === "boolean"
            ? Boolean(caps.townsquare_announcements)
            : ownerOrBoard,
        canReadChats:
          caps && typeof caps.chats_read === "boolean" ? Boolean(caps.chats_read) : stewardFallback,
        canModerateChats:
          caps && typeof caps.chats_moderate === "boolean" ? Boolean(caps.chats_moderate) : stewardFallback,
        canManageChats:
          caps && typeof caps.chats_manage === "boolean" ? Boolean(caps.chats_manage) : ownerOrBoard,
        canWriteMap: caps ? Boolean(caps.map_write) : ownerOrBoard,
        canWriteMerchants: caps ? Boolean(caps.merchants_write) : ownerOrBoard,
        canReadClassroom:
          caps && typeof caps.classroom_read === "boolean" ? Boolean(caps.classroom_read) : classroomFallback,
        canWriteClassroom:
          caps && typeof caps.classroom_write === "boolean" ? Boolean(caps.classroom_write) : classroomFallback,
        canViewMembers: caps ? Boolean(caps.members_read) : stewardFallback,
        canManageRoles: caps ? Boolean(caps.members_manage_roles) : ownerOrBoard,
        canViewInvites: caps ? Boolean(caps.invites_read) : stewardFallback,
        canManageInvites: caps ? Boolean(caps.invites_write) : ownerOrBoard,
        canBanNonStewards: caps ? Boolean(caps.members_ban) : stewardFallback,
        canViewAudit: caps ? Boolean(caps.audit_log_read) : stewardFallback,
      };
    }

    function getCommunityDisplayName() {
      if (state.communityProfile && state.communityProfile.display_name) {
        return state.communityProfile.display_name;
      }
      if (state.me && state.me.community_name) {
        return state.me.community_name;
      }
      return "Kijiji Community";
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
      const me = normalizeAdminMe(await api.getMe());
      state.me = me;
      state.view = "dashboard";
      state.activeTab = "home";
      state.loginBanner = null;
      render();
      await loadHomeOverview(true);
      render();
    }

    async function startQrChallenge() {
      stopQrTimers();
      const seq = state.qrRequestSeq;
      state.qrLoading = true;
      state.qrChallenge = null;
      state.qrError = null;
      state.qrStatusText = "Generating login QR code\u2026";
      state.qrSecondsLeft = 90;
      state.qrDeadlineMs = 0;
      render();

      try {
        const ch = await api.createQrChallenge();
        if (seq !== state.qrRequestSeq || state.view !== "login") {
          return;
        }
        // Unconditionally clear any intervals before creating new timers
        stopQrTimers();
        const activeSeq = state.qrRequestSeq;
        state.qrChallenge = ch;
        const nowMs = Date.now();
        const nowSec = Math.floor(nowMs / 1000);
        const remaining =
          typeof ch.expires_at_unix === "number" && ch.expires_at_unix > nowSec
            ? Math.min(90, ch.expires_at_unix - nowSec)
            : 90;
        const deadlineMs = nowMs + remaining * 1000;
        state.qrDeadlineMs = deadlineMs;
        state.qrSecondsLeft = computeWallClockSecondsLeft(deadlineMs, Date.now());
        state.qrStatusText = "Waiting for approval in Kijiji App\u2026";
        render();

        state.qrTickTimer = window.setInterval(function () {
          if (activeSeq !== state.qrRequestSeq || state.view !== "login" || !state.qrChallenge) {
            stopQrTimers();
            return;
          }
          const secsLeft = computeWallClockSecondsLeft(deadlineMs, Date.now());
          state.qrSecondsLeft = secsLeft;
          const prog = document.getElementById("qr-progress-bar");
          const lbl = document.getElementById("qr-countdown-label");
          if (prog) prog.value = secsLeft;
          if (lbl) {
            lbl.textContent = secsLeft > 0 ? "Expires in " + String(secsLeft) + " s" : "Expired";
          }
          if (secsLeft <= 0) {
            stopQrTimers();
            if (state.qrChallenge) state.qrChallenge.poll_secret = null;
            state.qrStatusText = "QR code expired \u2014 click Refresh QR to generate a new one.";
            render();
          }
        }, 1000);

        state.qrPollTimer = window.setInterval(async function () {
          if (activeSeq !== state.qrRequestSeq || !state.qrChallenge || state.view !== "login") {
            stopQrTimers();
            return;
          }
          const challengeId = state.qrChallenge.challenge_id;
          const pollSecret = state.qrChallenge.poll_secret;
          try {
            const res = await api.pollQrChallenge(challengeId, pollSecret);
            if (activeSeq !== state.qrRequestSeq || state.view !== "login") return;
            if (!res) return;
            if (res.status === "approved") {
              stopQrTimers();
              showToast("Approved from Kijiji App", "positive");
              await completeSignIn();
            } else if (res.status === "expired") {
              stopQrTimers();
              if (state.qrChallenge) state.qrChallenge.poll_secret = null;
              state.qrSecondsLeft = 0;
              state.qrStatusText = "QR code expired \u2014 click Refresh QR to generate a new one.";
              render();
            }
          } catch (err) {
            if (activeSeq !== state.qrRequestSeq || state.view !== "login") return;
            if (
              err &&
              (err.status === 401 ||
                err.status === 404 ||
                err.status === 410 ||
                err.status === 429 ||
                err.code === "ADMIN_QR_POLL_INVALID")
            ) {
              stopQrTimers();
              if (state.qrChallenge) state.qrChallenge.poll_secret = null;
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
        if (seq !== state.qrRequestSeq || state.view !== "login") {
          return;
        }
        state.qrLoading = false;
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
        showToast("Signed in with Browser Signer", "positive");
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

      if (!state.merchantSubTabTouched && perms.canWriteMerchants && getPendingClaimsCount() > 0) {
        state.merchantSubTab = "claims";
      }
    }

    async function loadMembersAndInvites(silent) {
      const isSilent = silent === true;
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
      if (!isSilent) {
        for (let i = 0; i < results.length; i += 1) {
          if (results[i].status === "rejected") {
            showToast(results[i].reason.message || "Failed to load members or invites", "danger");
          }
        }
      }
    }

    async function loadAuditLog(silent) {
      const isSilent = silent === true;
      state.auditLoading = true;
      if (!isSilent) render();
      try {
        const res = await api.getAuditLog();
        const rawEntries = Array.isArray(res && res.entries) ? res.entries : [];
        state.auditEntries = rawEntries.map(normalizeAuditEntry);
        state.auditLoaded = true;
      } catch (err) {
        if (!isSilent) {
          showToast(err ? err.message : "Could not load audit log", "danger");
        }
      } finally {
        state.auditLoading = false;
        if (!isSilent) render();
      }
    }

    function cloneProfileToDraft(profile) {
      return {
        display_name: profile.display_name,
        description: profile.description,
        welcome_message: profile.welcome_message,
        contact: profile.contact,
        default_language: profile.default_language,
        default_currency: profile.default_currency,
        tourist_can_post_general: Boolean(profile.tourist_can_post_general),
        market_categories: Array.isArray(profile.market_categories)
          ? profile.market_categories.slice()
          : DEFAULT_MARKET_CATEGORIES.slice(),
        avatar_image_url: profile.avatar_image_url || null,
        banner_image_url: profile.banner_image_url || null,
      };
    }

    async function loadCommunityProfile(silent) {
      const perms = getPermissions();
      if (!perms.canReadProfile) return;
      state.profileLoading = true;
      try {
        const res = await api.getCommunityProfile();
        const norm = normalizeCommunityProfile(res);
        state.communityProfile = norm;
        state.profileDraft = cloneProfileToDraft(norm);
        state.townsquareTouristCanPost = norm.tourist_can_post_general;
        state.profileLoaded = true;
        state.profileMediaFailed.clear();
      } catch (err) {
        if (!silent) {
          showToast(err ? err.message : "Could not load community profile", "danger");
        }
      } finally {
        state.profileLoading = false;
      }
    }

    function syncGovSignPendingPolling() {
      stopGovSignPollTimers();
      const tab = state.activeTab;
      const expectedKind = tab === "townsquare" ? 1 : tab === "chats" ? 30078 : null;
      const visibleForTab = filterGovernanceSignRequestsForTab(state.pendingGovernanceSignRequests, tab);
      if (state.view !== "dashboard" || expectedKind === null || visibleForTab.length === 0) {
        return;
      }

      state.govSignTickTimer = window.setInterval(function () {
        if (state.view !== "dashboard" || state.activeTab !== tab) {
          stopGovSignPollTimers();
          return;
        }
        const nodes = document.querySelectorAll("[data-gov-sign-expires]");
        for (let i = 0; i < nodes.length; i += 1) {
          const exp = Number(nodes[i].getAttribute("data-gov-sign-expires") || 0);
          nodes[i].textContent = "Expires in " + formatCountdownSeconds(exp);
        }
      }, 1000);

      state.govSignPollTimer = window.setInterval(async function () {
        if (state.view !== "dashboard" || state.activeTab !== tab) {
          stopGovSignPollTimers();
          return;
        }
        const prevForTab = filterGovernanceSignRequestsForTab(state.pendingGovernanceSignRequests, tab);
        const prevIds = new Set(prevForTab.map(function (r) { return r.req_id; }));
        try {
          const res = await api.getPendingGovernanceSignRequests();
          const allNextReqs = (Array.isArray(res && res.requests) ? res.requests : []).map(
            normalizeGovernanceSignRequest,
          );
          const nextForTab = filterGovernanceSignRequestsForTab(allNextReqs, tab);
          const nextIds = new Set(nextForTab.map(function (r) { return r.req_id; }));
          let resolvedAny = false;
          for (const prevId of prevIds) {
            if (!nextIds.has(prevId)) {
              resolvedAny = true;
              break;
            }
          }
          state.pendingGovernanceSignRequests = nextForTab;
          if (resolvedAny) {
            if (tab === "townsquare") {
              await loadTownsquare(true);
            } else if (tab === "chats") {
              await loadChats(true);
            }
            showToast("Phone signature received \u2014 published live!", "positive");
            syncGovSignPendingPolling();
            render();
            return;
          }
          if (nextForTab.length === 0) {
            stopGovSignPollTimers();
            render();
            return;
          }
          const slotId = tab === "townsquare" ? "townsquare-gov-pending-slot" : "chats-gov-pending-slot";
          const slot = document.getElementById(slotId);
          if (slot) {
            const strip = renderGovernancePendingStrip(tab);
            if (strip) {
              slot.replaceChildren(strip);
            } else {
              slot.replaceChildren();
            }
          }
        } catch {
          // Keep polling quietly on transient hiccups; 401 triggers onSessionExpired
        }
      }, 3000);
    }

    function mergeGovernancePendingRequests(tab, incomingRequests) {
      const keepOther = state.pendingGovernanceSignRequests.filter(function (r) {
        return tab === "townsquare" ? r.kind !== 1 : tab === "chats" ? r.kind !== 30078 : false;
      });
      const tabOnly = filterGovernanceSignRequestsForTab(incomingRequests, tab);
      state.pendingGovernanceSignRequests = tabOnly.concat(keepOther);
    }

    async function loadTownsquare(silent) {
      const perms = getPermissions();
      if (!perms.canReadTownsquare) return;
      state.townsquareLoading = true;
      try {
        const res = await api.getAdminTownsquare();
        const norm = normalizeAdminTownsquare(res);
        state.townsquareTouristCanPost = norm.tourist_can_post_general;
        state.townsquarePinnedIds = norm.pinned_announcement_ids;
        state.townsquareAnnouncements = norm.announcements;
        state.townsquareReportedPosts = norm.reported_posts;
        state.townsquareRecentPosts = norm.recent_posts;
        state.townsquareEncryptedNotice = norm.encrypted_reports_notice;
        mergeGovernancePendingRequests("townsquare", norm.pending_sign_requests);
        state.townsquareLoaded = true;
      } catch (err) {
        if (!silent) {
          showToast(err ? err.message : "Could not load Townsquare moderation data", "danger");
        }
      } finally {
        state.townsquareLoading = false;
        syncGovSignPendingPolling();
      }
    }

    async function loadChats(silent) {
      const perms = getPermissions();
      if (!perms.canReadChats) return;
      state.chatsLoading = true;
      try {
        const res = await api.getAdminChats();
        const norm = normalizeAdminChats(res);
        state.chatsOfficialChannels = norm.official_channels;
        state.chatsCommunityGroups = norm.community_groups;
        state.chatsE2eeNotice = norm.e2ee_boundary_notice;
        mergeGovernancePendingRequests("chats", norm.pending_sign_requests);
        state.chatsLoaded = true;
      } catch (err) {
        if (!silent) {
          showToast(err ? err.message : "Could not load community group chats", "danger");
        }
      } finally {
        state.chatsLoading = false;
        syncGovSignPendingPolling();
      }
    }

    async function loadGroupMessagesForSlug(slug) {
      state.chatsInspectSlug = slug;
      state.chatsInspectLoading = true;
      state.chatsInspectMessages = [];
      render();
      try {
        const res = await api.getGroupMessages(slug);
        if (state.chatsInspectSlug !== slug) return;
        const rawMsgs = Array.isArray(res && res.messages) ? res.messages : [];
        state.chatsInspectMessages = rawMsgs.map(normalizeGroupMessage);
      } catch (err) {
        if (state.chatsInspectSlug === slug) {
          showToast(err ? err.message : "Could not load group messages", "danger");
        }
      } finally {
        if (state.chatsInspectSlug === slug) {
          state.chatsInspectLoading = false;
          render();
        }
      }
    }

    async function loadHomeOverview(silent) {
      const isSilent = silent === true;
      const perms = getPermissions();
      state.homeRefreshing = true;
      if (!isSilent) render();
      try {
        const jobs = [loadMapAndMerchants()];
        if (perms.canReadProfile) {
          jobs.push(loadCommunityProfile(true));
        }
        if (perms.canReadTownsquare) {
          jobs.push(loadTownsquare(true));
        }
        if (perms.canReadChats) {
          jobs.push(loadChats(true));
        }
        if (perms.canReadClassroom) {
          jobs.push(loadClassroom(true));
        }
        if (perms.canViewMembers || perms.canViewInvites) {
          jobs.push(loadMembersAndInvites(true));
        }
        if (perms.canViewAudit) {
          jobs.push(loadAuditLog(true));
        }
        await Promise.allSettled(jobs);
      } finally {
        state.homeRefreshing = false;
      }
    }

    async function loadTabData(tab) {
      const perms = getPermissions();
      if (tab === "home") {
        await loadHomeOverview(false);
        render();
      } else if (tab === "profile" && perms.canReadProfile) {
        await loadCommunityProfile(false);
        render();
      } else if (tab === "townsquare" && perms.canReadTownsquare) {
        await loadTownsquare(false);
        render();
      } else if (tab === "chats" && perms.canReadChats) {
        await loadChats(false);
        render();
      } else if (tab === "map") {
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
      } else if (tab === "users" || tab === "invites" || tab === "admins" || tab === "members") {
        await loadMembersAndInvites(false);
        render();
      } else if (tab === "audit") {
        await loadAuditLog(false);
      }
    }

    function switchTab(tab) {
      if (state.activeTab === tab) return;
      destroyMapPickers();
      stopSignPollTimers();
      stopGovSignPollTimers();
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

    function memberHasStorefront(m) {
      return hasMemberStorefront(m, state.verifiedMerchants);
    }

    // ==================== LOGIN SCREEN ====================

    function renderLoginView() {
      const shell = el("div", { className: "login-shell" });
      const gate = el("div", { className: "auth-gate" });

      if (state.loginBanner) {
        const bannerCls = "banner banner-" + state.loginBanner.kind;
        gate.appendChild(
          el("div", { className: bannerCls, role: "alert" }, [
            iconEl(state.loginBanner.kind === "danger" ? "alert-circle" : "check-circle", "icon-sm"),
            el("span", { text: state.loginBanner.text }),
          ]),
        );
      }

      const card = el("section", { className: "auth-card" });

      card.appendChild(
        el("header", { className: "auth-card-hero" }, [
          el("div", { className: "login-hero-medallion" }, iconEl("kijiji-k", "icon-xl")),
          el("div", { className: "auth-hero-copy" }, [
            el("h1", { text: "Kijiji Community Admin" }),
            el("p", { text: "Sign in with your steward key to manage this community." }),
          ]),
        ]),
      );

      const body = el("div", { className: "auth-card-body" });

      const qrModeBtn = el(
        "button",
        {
          type: "button",
          role: "tab",
          "aria-selected": state.loginMethod === "qr" ? "true" : "false",
          className: state.loginMethod === "qr" ? "auth-segment-btn is-active" : "auth-segment-btn",
        },
        [iconEl("qr-code", "icon-sm"), "Kijiji App (QR)"],
      );
      qrModeBtn.addEventListener("click", function () {
        if (state.loginMethod === "qr") return;
        state.loginMethod = "qr";
        render();
        if (!state.qrChallenge && !state.qrError && !state.qrLoading) {
          startQrChallenge();
        }
      });

      const nip07ModeBtn = el(
        "button",
        {
          type: "button",
          role: "tab",
          "aria-selected": state.loginMethod === "nip07" ? "true" : "false",
          className: state.loginMethod === "nip07" ? "auth-segment-btn is-active" : "auth-segment-btn",
        },
        [iconEl("key", "icon-sm"), "Browser Signer"],
      );
      nip07ModeBtn.addEventListener("click", function () {
        if (state.loginMethod === "nip07") return;
        state.loginMethod = "nip07";
        render();
      });

      body.appendChild(
        el("div", { className: "auth-segment", role: "tablist", "aria-label": "Sign-in method" }, [
          qrModeBtn,
          nip07ModeBtn,
        ]),
      );

      if (state.loginMethod === "qr") {
        const panel = el("div", { className: "auth-panel" });
        panel.appendChild(
          el("p", {
            className: "auth-explain",
            text: "Open Workshop \u2192 Admin Dashboard Login in your Kijiji app and scan this QR code or type the 8-character code.",
          }),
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
          qrStage.appendChild(el("div", { className: "qr-canvas-frame" }, canvas));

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
              el("span", { className: "short-code-label", text: "Or Type 8-Character Code in App" }),
              el("div", { className: "short-code-value", text: shortCodeDisplay }),
              copyCodeBtn,
            ]),
          );

          qrStage.appendChild(
            el("div", { className: "sas-box" }, [
              el("div", null, [
                el("div", { className: "short-code-label", text: "Security Match Code" }),
                el("div", {
                  className: "field-hint",
                  text: "Confirm this 4-digit code matches inside your Kijiji app.",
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

        const refreshQrBtn = el(
          "button",
          { type: "button", className: "btn btn-secondary", disabled: state.qrLoading },
          [iconEl("refresh", "icon-sm"), state.qrLoading ? "Generating\u2026" : "Refresh QR"],
        );
        refreshQrBtn.addEventListener("click", function () {
          if (state.qrLoading) return;
          startQrChallenge();
        });
        qrStage.appendChild(refreshQrBtn);

        panel.appendChild(qrStage);
        body.appendChild(panel);
      } else {
        const nip07Detected = api.hasNip07Extension();
        const panel = el("div", { className: "auth-panel" });

        panel.appendChild(
          el("div", { className: "card-header" }, [
            el("div", null, [
              el("h2", { className: "card-title", text: "Desktop Browser Signer" }),
              el("p", {
                className: "card-subtitle",
                text: "Sign in with one click using your browser Nostr signer extension.",
              }),
            ]),
            el("span", {
              className: nip07Detected ? "pill pill-positive" : "pill pill-neutral",
              text: nip07Detected ? "Ready" : "Not Detected",
            }),
          ]),
        );

        panel.appendChild(
          el("div", { className: nip07Detected ? "banner banner-positive" : "banner banner-info" }, [
            iconEl(nip07Detected ? "check-circle" : "alert-circle", "icon-sm"),
            el("span", {
              text: nip07Detected
                ? "Browser signer detected. You will confirm sign-in and each admin save in your extension."
                : "No browser signer extension detected. Install a desktop Nostr signer (such as Alby or nos2x), or switch back to Kijiji App (QR).",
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
            state.nip07Busy ? "Waiting for Extension Signature\u2026" : "Sign in with Browser Signer",
          ],
        );
        nip07Btn.addEventListener("click", handleNip07Login);
        panel.appendChild(nip07Btn);

        body.appendChild(panel);
      }

      body.appendChild(
        el("p", {
          className: "auth-foot",
          text: "Passwordless sign-in \u00B7 Private keys never leave your device \u00B7 Session clears automatically when this tab closes.",
        }),
      );

      card.appendChild(body);
      gate.appendChild(card);

      gate.appendChild(
        el("div", { className: "auth-relay-chip" }, [
          iconEl("relay", "icon-sm"),
          formatRelayHost(window.location.origin),
        ]),
      );

      shell.appendChild(gate);
      return shell;
    }

    // ==================== UNIFIED IDENTITY LOCKUP & OPERATIONS DESK PRIMITIVES (ADR-0006 §16.2) ====================

    function findMemberByPubkey(pubkey) {
      const clean = String(pubkey || "").trim().toLowerCase();
      if (!clean) return null;
      for (let i = 0; i < state.members.length; i += 1) {
        if (state.members[i].pubkey === clean) return state.members[i];
      }
      if (state.me && state.me.pubkey === clean) return state.me;
      return null;
    }

    function renderStatusInline(variant, text) {
      const dotCls =
        variant === "positive"
          ? "status-dot status-dot-positive"
          : variant === "caution"
            ? "status-dot status-dot-caution"
            : variant === "danger"
              ? "status-dot status-dot-danger"
              : "status-dot status-dot-neutral";
      return el("span", { className: "status-inline" }, [
        el("span", { className: dotCls, "aria-hidden": "true" }),
        el("span", { text }),
      ]);
    }

    function renderRoleTagGroup(normRoles, maxVisible) {
      const roles = Array.isArray(normRoles) ? normRoles : [];
      const limit = typeof maxVisible === "number" && maxVisible > 0 ? maxVisible : 2;
      const shown = roles.slice(0, limit);
      const extra = roles.slice(limit);
      const nodes = shown.map(function (r) {
        return el("span", { className: roleBadgeClass(r), text: roleLabel(r) });
      });
      if (extra.length > 0) {
        nodes.push(
          el("span", {
            className: "pill pill-neutral",
            title: extra.map(roleLabel).join(", "),
            text: "+" + String(extra.length),
          }),
        );
      }
      return el("div", { className: "merchant-meta" }, nodes);
    }

    function renderIdentityLockup(opts) {
      const src = opts && typeof opts === "object" ? opts : {};
      const cleanPubkey = sanitizeOptionalHex64(src.pubkey) || String(src.pubkey || "").trim().toLowerCase();
      const memberFallback = !src.isShop && cleanPubkey ? findMemberByPubkey(cleanPubkey) : null;

      const displayName = sanitizeOptionalString(src.displayName) || (memberFallback ? memberFallback.display_name : null);
      const rawHandle = sanitizeOptionalString(src.handle) || (memberFallback ? memberFallback.primary_handle : null);
      const cleanHandle = rawHandle ? rawHandle.replace(/^@+/, "") : null;
      const nip05 = sanitizeOptionalString(src.nip05) || (memberFallback ? memberFallback.nip05 : null);
      const avatarSha = sanitizeOptionalHex64(src.avatarSha256) || (memberFallback ? memberFallback.avatar_sha256 : null);

      const size = src.size === "sm" || src.size === "lg" ? src.size : "md";
      const isShop = Boolean(src.isShop);
      const onDark = Boolean(src.onDark);
      const hideCopy = Boolean(src.hideCopy);

      const headline = resolveIdentityDisplayName({
        displayName,
        handle: cleanHandle,
        fallback: src.fallbackName || (isShop ? "Community Shop" : "Community Member"),
      });

      const avatarEl = el("div", {
        className: isShop
          ? "id-avatar id-avatar-" + size + " id-avatar-shop"
          : "id-avatar id-avatar-" + size + " " + pickAvatarMonogramPalette(cleanPubkey || headline).cls,
        "aria-hidden": "true",
      });

      if (isShop) {
        avatarEl.appendChild(iconEl(src.shopIcon || "market-stall", size === "sm" ? "icon-sm" : ""));
      } else {
        const initials = computeProfileInitials(
          displayName || cleanHandle || "",
          src.fallbackName || cleanPubkey.slice(0, 2) || "CM",
        );
        avatarEl.textContent = initials;
      }

      if (cleanPubkey && avatarSha) {
        const cachedDataUrl = avatarCache.getCached(cleanPubkey, avatarSha);
        if (isSafeImageDataUrl(cachedDataUrl)) {
          avatarEl.replaceChildren(createSafeImageEl(cachedDataUrl, "", "id-avatar-img"));
        } else if (state.view === "dashboard") {
          avatarCache.ensure(cleanPubkey, avatarSha).then(function (dataUrl) {
            if (!avatarEl.isConnected || state.view !== "dashboard") return;
            if (isSafeImageDataUrl(dataUrl)) {
              avatarEl.replaceChildren(createSafeImageEl(dataUrl, "", "id-avatar-img"));
            }
          });
        }
      }

      const subItems = [];
      if (src.subtitle) {
        subItems.push(el("span", { className: "id-subtitle-text", text: String(src.subtitle) }));
      } else if (!isShop) {
        if (cleanHandle && headline.toLowerCase() !== ("@" + cleanHandle).toLowerCase()) {
          subItems.push(el("span", { className: "id-handle", text: "@" + cleanHandle }));
        } else if (nip05 && headline.toLowerCase() !== nip05.toLowerCase()) {
          subItems.push(el("span", { className: "id-handle", text: nip05 }));
        }
      }

      if (!hideCopy && cleanPubkey) {
        const fullNpub = pubkeyHexToNpub(cleanPubkey) || cleanPubkey;
        const shortNpub = formatNpubShort(fullNpub) || shortHex(cleanPubkey, 8, 6);
        const copyBtn = el(
          "button",
          {
            type: "button",
            className: "id-copy-npub",
            title: "Copy public key (" + fullNpub + ")",
            "aria-label": "Copy public key for " + headline,
          },
          [
            iconEl("copy", onDark ? "icon-sm icon-on-dark" : "icon-sm"),
            el("span", { text: shortNpub }),
          ],
        );
        copyBtn.addEventListener("click", function (evt) {
          evt.stopPropagation();
          copyText(fullNpub, "Public key (npub)");
        });
        subItems.push(copyBtn);
      }

      const textCol = el("div", { className: "id-text" }, [
        el("span", { className: "id-name", text: headline, title: headline }),
        subItems.length > 0 ? el("div", { className: "id-subline" }, subItems) : null,
      ]);

      const lockupCls =
        "id-lockup" +
        (size === "sm" ? " id-lockup-sm" : "") +
        (onDark ? " id-lockup-on-dark" : "");

      return el("div", { className: lockupCls }, [avatarEl, textCol]);
    }

    // ==================== AUTHENTICATED SHELL (ESPRESSO SIDEBAR + TOPBAR) ====================

    function getNavGroups(perms) {
      const pendingClaimsCount = perms.canWriteMerchants ? getPendingClaimsCount() : 0;
      const pendingSignsCount = perms.canReadClassroom ? state.pendingSignRequests.length : 0;
      const pendingReportedPostsCount = perms.canReadTownsquare ? state.townsquareReportedPosts.length : 0;

      const groups = [
        {
          heading: "Overview",
          items: [
            { id: "home", label: "Home", icon: "house", visible: true, badge: 0, planned: false },
          ],
        },
        {
          heading: "Community",
          items: [
            {
              id: "profile",
              label: "Profile",
              icon: "home-heart",
              visible: perms.canReadProfile,
              badge: 0,
              planned: false,
            },
            { id: "map", label: "Map & Location", icon: "map", visible: true, badge: 0, planned: false },
            {
              id: "merchants",
              label: "Merchants",
              icon: "market-stall",
              visible: true,
              badge: pendingClaimsCount,
              badgeLabel: "pending merchant claims",
              planned: false,
            },
            {
              id: "classroom",
              label: "Classroom",
              icon: "graduation-cap",
              visible: perms.canReadClassroom,
              badge: pendingSignsCount,
              badgeLabel: "pending phone signatures",
              planned: false,
            },
            {
              id: "townsquare",
              label: "Townsquare",
              icon: "megaphone",
              visible: perms.canReadTownsquare,
              badge: pendingReportedPostsCount,
              badgeLabel: "reported posts pending review",
              planned: false,
            },
            {
              id: "chats",
              label: "Chats",
              icon: "chat-bubble",
              visible: perms.canReadChats,
              badge: 0,
              planned: false,
            },
            { id: "workshop", label: "Workshop", icon: "wrench", visible: true, badge: 0, planned: true },
          ],
        },
        {
          heading: "People & Access",
          items: [
            { id: "users", label: "Users", icon: "people", visible: perms.canViewMembers, badge: 0, planned: false },
            { id: "invites", label: "Invites", icon: "person-plus", visible: perms.canViewInvites, badge: 0, planned: false },
            { id: "admins", label: "Admins", icon: "shield", visible: perms.canViewMembers, badge: 0, planned: false },
          ],
        },
        {
          heading: "System & Tools",
          items: [
            { id: "ai", label: "AI", icon: "sparkle", visible: true, badge: 0, planned: true },
            { id: "mcp", label: "MCP / API", icon: "plug", visible: true, badge: 0, planned: true },
            { id: "audit", label: "Audit Log", icon: "history", visible: perms.canViewAudit, badge: 0, planned: false },
            { id: "settings", label: "Settings", icon: "gear", visible: true, badge: 0, planned: true },
          ],
        },
      ];

      return groups
        .map(function (g) {
          return {
            heading: g.heading,
            items: g.items.filter(function (it) {
              return it.visible;
            }),
          };
        })
        .filter(function (g) {
          return g.items.length > 0;
        });
    }

    function getActiveTabMeta(perms) {
      const groups = getNavGroups(perms);
      for (let g = 0; g < groups.length; g += 1) {
        const items = groups[g].items;
        for (let i = 0; i < items.length; i += 1) {
          if (items[i].id === state.activeTab) return items[i];
        }
      }
      return { id: "home", label: "Home", subtitle: "Community overview" };
    }

    function renderSidebar(perms) {
      const me = state.me || {};
      const authMeta = api.getAuthMeta();
      const isNip07 = (me.auth_method || authMeta.authMethod) === "nip07";
      const methodLabel = isNip07 ? "Browser Signer" : "Kijiji App";
      const methodIcon = isNip07 ? "key" : "phone";

      const sidebar = el("aside", {
        className: state.sidebarCollapsed ? "shell-sidebar is-collapsed" : "shell-sidebar",
        "aria-label": "Admin navigation",
      });

      const topWrap = el("div", { className: "shell-sidebar-top" });

      // Brand header
      topWrap.appendChild(
        el("div", { className: "sidebar-brand" }, [
          el("div", { className: "brand-medallion" }, iconEl("kijiji-k", "icon-lg")),
          el("div", { className: "brand-text" }, [
            el("h1", { className: "brand-title", text: getCommunityDisplayName() }),
            el("span", {
              className: "brand-subtitle",
              text: formatRelayHost(me.relay_origin || window.location.origin),
            }),
          ]),
        ]),
      );

      // Grouped Navigation
      const nav = el("nav", { className: "sidebar-nav", role: "tablist", "aria-label": "Admin sections" });
      const groups = getNavGroups(perms);
      for (let g = 0; g < groups.length; g += 1) {
        const group = groups[g];
        const groupEl = el("div", { className: "sidebar-nav-group" });
        groupEl.appendChild(el("div", { className: "sidebar-nav-heading", text: group.heading }));

        for (let i = 0; i < group.items.length; i += 1) {
          const item = group.items[i];
          const active = state.activeTab === item.id;
          const iconClass = active ? "icon-sm" : "icon-sm icon-on-dark";
          const children = [iconEl(item.icon, iconClass), el("span", { className: "sidebar-nav-label", text: item.label })];
          if (item.badge > 0) {
            children.push(
              el("span", {
                className: "sidebar-nav-badge",
                "aria-label": String(item.badge) + " " + (item.badgeLabel || "pending"),
                text: String(item.badge),
              }),
            );
          } else if (item.planned) {
            children.push(el("span", { className: "sidebar-nav-soon", text: "Soon" }));
          }

          const itemCls =
            "sidebar-nav-item" +
            (active ? " is-active" : "") +
            (item.planned ? " is-planned" : "");

          const btn = el(
            "button",
            {
              type: "button",
              role: "tab",
              title: item.label,
              "aria-selected": active ? "true" : "false",
              className: itemCls,
            },
            children,
          );
          btn.addEventListener("click", function () {
            switchTab(item.id);
          });
          groupEl.appendChild(btn);
        }
        nav.appendChild(groupEl);
      }
      topWrap.appendChild(nav);
      sidebar.appendChild(topWrap);

      // Bottom-left signed-in Profile Card + Sign Out (IdentityLockup, ADR-0006 §16.2)
      const primaryRoleId = perms.roles[0] || "steward";
      const memberSelf = findMemberByPubkey(me.pubkey);

      const roleChips = perms.roles.slice(0, 2).map(function (r, idx) {
        return el("span", {
          className: idx === 0 ? "sidebar-role-chip" : "sidebar-role-chip sidebar-role-chip-muted",
          text: roleLabel(r),
        });
      });

      const signOutBtn = el(
        "button",
        { type: "button", className: "sidebar-logout-btn", title: "Sign Out" },
        [
          iconEl("logout", "icon-sm icon-on-dark"),
          el("span", { className: "sidebar-logout-label", text: "Sign Out" }),
        ],
      );
      signOutBtn.addEventListener("click", handleSignOut);

      const profileCard = el("div", { className: "sidebar-profile" }, [
        renderIdentityLockup({
          pubkey: me.pubkey || "",
          displayName: me.display_name || (memberSelf ? memberSelf.display_name : null),
          handle: me.primary_handle || (memberSelf ? memberSelf.primary_handle : null),
          nip05: me.nip05 || (memberSelf ? memberSelf.nip05 : null),
          avatarSha256: me.avatar_sha256 || (memberSelf ? memberSelf.avatar_sha256 : null),
          size: "lg",
          onDark: true,
          fallbackName: roleLabel(primaryRoleId),
        }),
        roleChips.length > 0 ? el("div", { className: "sidebar-profile-roles" }, roleChips) : null,
        el("div", { className: "sidebar-session-row" }, [
          iconEl(methodIcon, "icon-sm icon-on-dark"),
          el("span", { text: "Signed in via " + methodLabel }),
        ]),
        signOutBtn,
      ]);

      sidebar.appendChild(el("div", { className: "sidebar-footer" }, profileCard));
      return sidebar;
    }

    function renderWorkspaceTopBar(perms) {
      const me = state.me || {};
      const activeMeta = getActiveTabMeta(perms);

      const toggleBtn = el(
        "button",
        {
          type: "button",
          className: "shell-collapse-btn",
          title: state.sidebarCollapsed ? "Expand navigation" : "Collapse navigation",
          "aria-label": state.sidebarCollapsed ? "Expand navigation" : "Collapse navigation",
          "aria-expanded": state.sidebarCollapsed ? "false" : "true",
        },
        iconEl("menu", "icon-sm"),
      );
      toggleBtn.addEventListener("click", function () {
        state.sidebarCollapsed = !state.sidebarCollapsed;
        render();
      });

      const refreshBtn = el(
        "button",
        {
          type: "button",
          className: "btn btn-secondary btn-sm",
          disabled:
            state.homeRefreshing ||
            state.classroomLoading ||
            state.auditLoading ||
            state.profileLoading ||
            state.townsquareLoading ||
            state.chatsLoading,
        },
        [
          iconEl("refresh", "icon-sm"),
          state.homeRefreshing ? "Refreshing\u2026" : "Refresh",
        ],
      );
      refreshBtn.addEventListener("click", function () {
        loadTabData(state.activeTab);
      });

      const relayHost = formatRelayHost(me.relay_origin || window.location.origin);

      const rightItems = [
        el("span", { className: "status-pill", title: "Connected community relay" }, [
          el("span", { className: "status-dot", "aria-hidden": "true" }),
          el("span", { text: relayHost }),
        ]),
      ];
      if (!activeMeta.planned) {
        rightItems.push(refreshBtn);
      }

      return el("header", { className: "shell-topbar" }, [
        el("div", { className: "shell-topbar-left" }, [
          toggleBtn,
          el("div", { className: "shell-heading-group" }, [
            el("h2", { className: "shell-page-heading", text: activeMeta.label }),
            el("p", { className: "shell-page-subtitle", text: getCommunityDisplayName() }),
          ]),
        ]),
        el("div", { className: "shell-topbar-right" }, rightItems),
      ]);
    }

    function renderPlannedTab(tabId) {
      const def = PLANNED_MODULES[tabId];
      if (!def) return renderHomeTab(getPermissions());

      const features = el(
        "div",
        { className: "planned-grid" },
        def.features.map(function (f) {
          return el("div", { className: "planned-feature" }, [
            el("span", { className: "planned-feature-title", text: f.title }),
            el("span", { className: "planned-feature-desc", text: f.desc }),
          ]);
        }),
      );

      return el("section", { className: "card planned-card" }, [
        el("div", { className: "planned-hero" }, [
          el("div", { className: "planned-icon-wrap" }, iconEl(def.icon, "icon-lg")),
          el("div", null, [
            el("div", { className: "planned-title-row" }, [
              el("h3", { className: "planned-title", text: def.title }),
              el("span", { className: "pill pill-neutral", text: "Planned Module" }),
            ]),
            el("p", { className: "planned-lead", text: def.lead }),
          ]),
        ]),
        features,
      ]);
    }

    // ==================== TAB 0: HOME OVERVIEW ("OPERATIONS DESK", ADR-0006 §16.4) ====================

    function makePulseCell(opts) {
      const btn = el("button", { type: "button", className: "pulse-cell" }, [
        el("div", { className: "pulse-cell-head" }, [
          el("span", { className: "pulse-label", text: opts.label }),
          iconEl(opts.icon, "icon-sm"),
        ]),
        el("div", { className: "pulse-value", text: opts.value }),
        el("div", { className: "pulse-meta" }, [
          opts.dotVariant
            ? el("span", { className: "status-dot status-dot-" + opts.dotVariant, "aria-hidden": "true" })
            : null,
          el("span", { text: opts.meta }),
        ]),
      ]);
      btn.addEventListener("click", opts.onClick);
      return btn;
    }

    function renderHomeTab(perms) {
      const wrap = el("div", { className: "stack-lg" });
      const me = state.me || {};
      const authMeta = api.getAuthMeta();
      const isNip07 = (me.auth_method || authMeta.authMethod) === "nip07";

      const pinnedVerifiedCount = state.verifiedMerchants.filter(function (m) {
        return m.has_storefront;
      }).length;
      const pendingClaimsCount = perms.canWriteMerchants ? getPendingClaimsCount() : 0;
      const openReportsCount = perms.canReadTownsquare ? state.townsquareReportedPosts.length : 0;
      const classroomPendingCount = perms.canReadClassroom ? state.pendingSignRequests.length : 0;
      const govAnnouncementPendingCount = perms.canReadTownsquare
        ? filterGovernanceSignRequestsForTab(state.pendingGovernanceSignRequests, "townsquare").length
        : 0;
      const govChatsPendingCount = perms.canReadChats
        ? filterGovernanceSignRequestsForTab(state.pendingGovernanceSignRequests, "chats").length
        : 0;
      const totalPendingSignsCount = classroomPendingCount + govAnnouncementPendingCount + govChatsPendingCount;

      const activeMembersCount = state.members.filter(function (m) {
        return !m.is_banned;
      }).length;
      const activeInvitesCount = state.invites.filter(function (inv) {
        return !inv.revoked && !inv.revoked_at_unix && !inv.is_revoked;
      }).length;

      const mapConfigured = Boolean(state.mapConfig && state.mapConfig.configured_in_db);
      const mapPreset = state.mapConfig
        ? root.KijijiMapPicker.getRadiusPreset(state.mapConfig.radius_meters)
        : null;

      // 1. Compact Hairline-Divided Community Pulse Bar
      const pulseCells = [];
      if (perms.canViewMembers) {
        pulseCells.push(
          makePulseCell({
            label: "Members",
            icon: "people",
            value: state.membersLoaded ? String(activeMembersCount) : "\u2014",
            meta: state.membersLoaded
              ? String(activeInvitesCount) + " active invite" + (activeInvitesCount === 1 ? "" : "s")
              : "Loading\u2026",
            onClick() {
              switchTab("users");
            },
          }),
        );
      } else {
        pulseCells.push(
          makePulseCell({
            label: "Map Area",
            icon: "map",
            value: mapPreset ? mapPreset.label : "\u2014",
            meta: mapConfigured ? "Boundary active" : "Default settings",
            dotVariant: mapConfigured ? "positive" : "caution",
            onClick() {
              switchTab("map");
            },
          }),
        );
      }

      pulseCells.push(
        makePulseCell({
          label: "Verified Shops",
          icon: "market-stall",
          value: state.merchantsLoaded ? String(state.verifiedMerchants.length) : "\u2014",
          meta: state.merchantsLoaded ? String(pinnedVerifiedCount) + " on map" : "Loading\u2026",
          onClick() {
            state.merchantSubTab = "verified";
            state.merchantSubTabTouched = true;
            switchTab("merchants");
          },
        }),
      );

      if (perms.canWriteMerchants) {
        pulseCells.push(
          makePulseCell({
            label: "Open Claims",
            icon: "checklist",
            value: state.claimsLoaded ? String(pendingClaimsCount) : "\u2014",
            meta: pendingClaimsCount > 0 ? "Waiting for review" : "All reviewed",
            dotVariant: pendingClaimsCount > 0 ? "caution" : "positive",
            onClick() {
              state.merchantSubTab = "claims";
              state.merchantSubTabTouched = true;
              switchTab("merchants");
            },
          }),
        );
      }

      if (perms.canReadTownsquare) {
        pulseCells.push(
          makePulseCell({
            label: "Open Reports",
            icon: "megaphone",
            value: state.townsquareLoaded ? String(openReportsCount) : "\u2014",
            meta: openReportsCount > 0 ? "Needs review" : "Queue clear",
            dotVariant: openReportsCount > 0 ? "danger" : "positive",
            onClick() {
              switchTab("townsquare");
            },
          }),
        );
      }

      if (perms.canReadClassroom) {
        pulseCells.push(
          makePulseCell({
            label: "Active Courses",
            icon: "graduation-cap",
            value: state.classroomLoaded ? String(state.classroomCourses.length) : "\u2014",
            meta: state.classroomLoaded
              ? String(state.classroomLessons.length) + " lesson" + (state.classroomLessons.length === 1 ? "" : "s")
              : "Loading\u2026",
            onClick() {
              switchTab("classroom");
            },
          }),
        );
      }

      wrap.appendChild(el("section", { className: "pulse-bar", "aria-label": "Community pulse" }, pulseCells));

      // 2. Actionable "Needs Attention" Inbox
      const inboxItems = [];
      const addInboxRow = function (variant, title, desc, ctaText, onClick) {
        const jumpBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
          ctaText,
          iconEl("arrow-right", "icon-sm"),
        ]);
        jumpBtn.addEventListener("click", onClick);
        inboxItems.push(
          el("div", { className: "inbox-row" }, [
            el("div", { className: "inbox-row-main" }, [
              el("span", { className: "status-dot status-dot-" + variant, "aria-hidden": "true" }),
              el("div", { className: "inbox-row-copy" }, [
                el("span", { className: "inbox-row-title", text: title }),
                el("span", { className: "inbox-row-desc", text: desc }),
              ]),
            ]),
            jumpBtn,
          ]),
        );
      };

      if (perms.canWriteMerchants && pendingClaimsCount > 0) {
        addInboxRow(
          "caution",
          String(pendingClaimsCount) + " merchant claim" + (pendingClaimsCount === 1 ? "" : "s") + " waiting",
          "Verify ownership in person or with a trusted steward before publishing on the community map.",
          "Review Claims",
          function () {
            state.merchantSubTab = "claims";
            state.merchantSubTabTouched = true;
            switchTab("merchants");
          },
        );
      }

      if (perms.canReadTownsquare && openReportsCount > 0) {
        addInboxRow(
          "danger",
          String(openReportsCount) + " reported post" + (openReportsCount === 1 ? "" : "s") + " in Townsquare",
          "Review member flags and decide whether to remove the post or dismiss the report.",
          "Review Reports",
          function () {
            switchTab("townsquare");
          },
        );
      }

      if (totalPendingSignsCount > 0) {
        const signTargetTab =
          classroomPendingCount > 0
            ? "classroom"
            : govAnnouncementPendingCount > 0
              ? "townsquare"
              : "chats";
        addInboxRow(
          "caution",
          String(totalPendingSignsCount) + " draft" + (totalPendingSignsCount === 1 ? "" : "s") + " waiting for phone signature",
          "Open Workshop \u2192 Admin Dashboard Login on your Kijiji phone to approve and publish.",
          "Open Signing Queue",
          function () {
            if (signTargetTab === "classroom") {
              state.classroomView = "pending";
              state.classroomSubTab = "pending";
            }
            switchTab(signTargetTab);
          },
        );
      }

      if (perms.canWriteMap && state.mapConfig && !mapConfigured) {
        addInboxRow(
          "caution",
          "Community map area is using default settings",
          "Confirm your town center and radius so nearby shops sync accurately.",
          "Set Map Area",
          function () {
            switchTab("map");
          },
        );
      }

      const inboxCard = el("section", { className: "card card-flush", "aria-label": "Needs attention" }, [
        el("div", { className: "card-header" }, [
          el("h3", { className: "card-title" }, [iconEl("checklist"), "Needs Attention"]),
          renderStatusInline(
            inboxItems.length > 0 ? "caution" : "positive",
            inboxItems.length > 0
              ? String(inboxItems.length) + " item" + (inboxItems.length === 1 ? "" : "s")
              : "Caught up",
          ),
        ]),
      ]);

      if (inboxItems.length === 0) {
        inboxCard.appendChild(
          el("div", { className: "inbox-clear-row" }, [
            iconEl("check-circle", "icon-sm icon-positive"),
            el("span", { text: "Everything is caught up \u2014 no pending claims, open reports, or phone signatures." }),
          ]),
        );
      } else {
        inboxCard.appendChild(el("div", { className: "desk-list" }, inboxItems));
      }
      wrap.appendChild(inboxCard);

      // 3. Two-Column Desk Grid: Recent Activity + Compact Community Status
      const deskCols = [];

      if (perms.canViewAudit) {
        const auditCard = el("section", { className: "card card-flush" });
        const openAuditBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, [
          "View All",
          iconEl("arrow-right", "icon-sm"),
        ]);
        openAuditBtn.addEventListener("click", function () {
          switchTab("audit");
        });

        auditCard.appendChild(
          el("div", { className: "card-header" }, [
            el("h3", { className: "card-title" }, [iconEl("history"), "Recent Activity"]),
            openAuditBtn,
          ]),
        );

        const recent = state.auditEntries.slice(0, 5);
        if (recent.length === 0) {
          auditCard.appendChild(
            el("div", { className: "empty-state" }, [
              el("p", { text: state.auditLoaded ? "No steward activity yet." : "Loading activity\u2026" }),
            ]),
          );
        } else {
          const list = el("div", { className: "desk-list" });
          for (let i = 0; i < recent.length; i += 1) {
            const entry = recent[i];
            list.appendChild(
              el("div", { className: "desk-row" }, [
                el("div", { className: "desk-row-left" }, [
                  renderIdentityLockup({
                    pubkey: entry.steward_pubkey,
                    displayName: entry.steward_display_name,
                    handle: entry.steward_handle,
                    avatarSha256: entry.steward_avatar_sha256,
                    size: "sm",
                    hideCopy: true,
                    subtitle: formatAuditActionLabel(entry.action),
                  }),
                ]),
                el("span", { className: "field-hint", text: formatUnixTime(entry.timestamp_unix) }),
              ]),
            );
          }
          auditCard.appendChild(list);
        }
        deskCols.push(auditCard);
      }

      const statusCard = el("section", { className: "card card-flush" }, [
        el("div", { className: "card-header" }, [
          el("h3", { className: "card-title" }, [iconEl("relay"), "Community Status"]),
          renderStatusInline(mapConfigured ? "positive" : "caution", mapConfigured ? "Online" : "Setup Needed"),
        ]),
        el("div", { className: "kv-list" }, [
          el("div", { className: "kv-row" }, [
            el("span", { className: "kv-label", text: "Community" }),
            el("span", { className: "kv-value", text: getCommunityDisplayName() }),
          ]),
          el("div", { className: "kv-row" }, [
            el("span", { className: "kv-label", text: "Relay" }),
            el("span", { className: "kv-value mono", text: formatRelayHost(me.relay_origin || window.location.origin) }),
          ]),
          el("div", { className: "kv-row" }, [
            el("span", { className: "kv-label", text: "Map Area" }),
            el("span", { className: "kv-value", text: mapPreset ? mapPreset.label : "Loading\u2026" }),
          ]),
          el("div", { className: "kv-row" }, [
            el("span", { className: "kv-label", text: "Signed in with" }),
            el("span", { className: "kv-value", text: isNip07 ? "Browser Signer" : "Kijiji App" }),
          ]),
        ]),
      ]);

      const shortcuts = [];
      const addHomeShortcut = function (icon, label, onClick) {
        const b = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
          iconEl(icon, "icon-sm"),
          label,
        ]);
        b.addEventListener("click", onClick);
        shortcuts.push(b);
      };
      if (perms.canWriteProfile) {
        addHomeShortcut("home-heart", "Community Profile", function () {
          switchTab("profile");
        });
      }
      if (perms.canWriteClassroom) {
        addHomeShortcut("graduation-cap", "New Course", function () {
          startCourseWizard(null);
          switchTab("classroom");
        });
      }
      if (perms.canViewInvites) {
        addHomeShortcut("person-plus", "Create Invite", function () {
          switchTab("invites");
        });
      }
      addHomeShortcut("map", "Map Settings", function () {
        switchTab("map");
      });
      if (shortcuts.length > 0) {
        statusCard.appendChild(el("div", { className: "status-shortcuts" }, shortcuts));
      }

      deskCols.push(statusCard);
      wrap.appendChild(el("div", { className: deskCols.length > 1 ? "home-desk-grid" : "stack-lg" }, deskCols));

      return wrap;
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
            text: cfg.configured_in_db ? "Custom Map Active" : "Default Map Settings",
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
              text: "Defines the community boundary, private map tiles, and nearby OpenStreetMap sync area.",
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
              text: "Pull public Bitcoin-accepting shops inside this radius from OpenStreetMap.",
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
        state.merchantSubTab = pin.verified ? "verified" : "nearby";
        state.merchantSubTabTouched = true;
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

    // ==================== TAB 2: MERCHANTS & CLAIMS ("OPERATIONS DESK", ADR-0006 §16.4) ====================

    function categoryLabel(catId) {
      const clean = String(catId || "merchant").trim().toLowerCase();
      for (let i = 0; i < SHOP_CATEGORIES.length; i += 1) {
        if (SHOP_CATEGORIES[i].id === clean) return SHOP_CATEGORIES[i].label;
      }
      return clean ? clean.charAt(0).toUpperCase() + clean.slice(1) : "Merchant";
    }

    function closeMerchantDrawer() {
      if (state.drawerMapPicker) {
        state.drawerMapPicker.destroy();
        state.drawerMapPicker = null;
      }
      state.merchantDrawer = null;
      render();
      restoreDialogFocus();
    }

    function openVerifiedShopDrawer(merchant, triggerEl) {
      captureDialogTrigger(triggerEl);
      const cfg = state.mapConfig || {
        center_lat: DEFAULT_MAP_CENTER_LAT,
        center_lon: DEFAULT_MAP_CENTER_LON,
      };
      const isNew = !merchant || !merchant.shop_pubkey;
      const m = merchant || {};
      const hasCoords =
        typeof m.lat === "number" &&
        Number.isFinite(m.lat) &&
        typeof m.lon === "number" &&
        Number.isFinite(m.lon);
      state.merchantDrawer = {
        kind: isNew ? "new_pin" : "verified",
        merchant: isNew ? null : m,
        shop_pubkey: m.shop_pubkey || "",
        memberSearch: "",
        shop_name: typeof m.raw_shop_name === "string" ? m.raw_shop_name : m.shop_name || "",
        shop_category: m.shop_category || "merchant",
        landmark_label: m.landmark_label || "",
        lat: hasCoords ? m.lat : Number(cfg.center_lat),
        lon: hasCoords ? m.lon : Number(cfg.center_lon),
        osm_node_id: m.osm_node_id ? String(m.osm_node_id) : "",
        publish_public_pin: m.has_storefront === false ? true : m.publish_public_pin !== false,
        has_storefront: Boolean(m.has_storefront),
        confirmRemove: false,
        saving: false,
        error: null,
      };
      render();
    }

    function openNearbyShopDrawer(osmMerchant, startLinking, triggerEl) {
      captureDialogTrigger(triggerEl);
      const verifiedMembers = getVerifiedMerchantMembers();
      state.merchantDrawer = {
        kind: "nearby",
        osm: osmMerchant,
        showLinkPicker: Boolean(startLinking),
        memberSearch: "",
        selectedPubkey: verifiedMembers.length === 1 ? verifiedMembers[0].pubkey : "",
        saving: false,
        error: null,
      };
      render();
    }

    function openClaimDrawer(claim, triggerEl) {
      captureDialogTrigger(triggerEl);
      const cfg = state.mapConfig || {
        center_lat: DEFAULT_MAP_CENTER_LAT,
        center_lon: DEFAULT_MAP_CENTER_LON,
      };
      const isOsm = claim.osm_node_id !== null && claim.osm_node_id !== undefined;
      const hasCoords = Number.isFinite(claim.lat) && Number.isFinite(claim.lon);
      state.merchantDrawer = {
        kind: "claim",
        claim,
        isOsm,
        shop_name: claim.requested_shop_name || "",
        shop_category: claim.requested_category || "merchant",
        landmark_label: claim.requested_landmark || "",
        lat: hasCoords ? claim.lat : Number(cfg.center_lat),
        lon: hasCoords ? claim.lon : Number(cfg.center_lon),
        review_reason: "",
        antiHijackConfirmed: false,
        rejectMode: false,
        rejectReason: "",
        saving: false,
        error: null,
      };
      render();
    }

    function closeShopInviteModal() {
      if (state.shopInviteMapPicker) {
        state.shopInviteMapPicker.destroy();
        state.shopInviteMapPicker = null;
      }
      state.shopInviteModal = null;
      render();
      restoreDialogFocus();
    }

    function openShopInviteModal(osmMerchant, triggerEl) {
      captureDialogTrigger(triggerEl);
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

      const backdrop = el("div", { className: "modal-backdrop" });
      backdrop.addEventListener("click", function (evt) {
        if (evt.target === backdrop && !modal.saving) {
          closeShopInviteModal();
        }
      });

      const dialog = el("div", {
        className: "modal-dialog",
        role: "dialog",
        "aria-modal": "true",
        "aria-labelledby": "shop-invite-modal-title",
        tabindex: "-1",
      });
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
            el("h2", { id: "shop-invite-modal-title", className: "card-title" }, [
              iconEl("qr-code"),
              isOsm ? "Create Shop-Linked QR Invite" : "Create New Shop Invite",
            ]),
            el("p", {
              className: "card-subtitle",
              text: isOsm
                ? "Mint a single-use Verified Merchant invite linked to this OpenStreetMap shop."
                : "Mint a single-use Verified Merchant invite with a pre-confirmed storefront map pin.",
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
                ? "Single-use invite ready: when the owner scans this, they become a Verified Merchant and automatically claim this map pin."
                : "Single-use invite ready: when the owner scans this, they become a Verified Merchant and publish this map pin.",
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
          "Copy Invite Link",
        ]);
        copyUriBtn.addEventListener("click", function () {
          copyText(res.invite_uri || "", "Shop invite link");
        });

        dialog.appendChild(
          el("div", { className: "invite-result" }, [
            ...qrWrap,
            el("div", { className: "invite-result-details" }, [
              el("div", {
                className: "toggle-title",
                text: String(res.shop_name || modal.shop_name) + " \u00B7 Single-Use (1/1)",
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
              text: "Single-use invite: when the real owner scans this, they become a Verified Merchant and automatically replace the unclaimed map pin.",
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

      if (!isOsm) {
        form.appendChild(el("div", { id: "shop-invite-mini-map-host" }));
      }

      form.appendChild(
        el("details", { className: "tech-details" }, [
          el("summary", {
            text:
              "Coordinates" +
              (isOsm ? " & OpenStreetMap ID (#" + String(modal.osm_node_id) + ")" : ""),
          }),
          el("div", { className: "tech-details-body" }, [
            el("div", { className: "form-grid-2" }, [
              el("div", { className: "field" }, [el("label", { for: "si-lat", text: "Latitude" }), latInput]),
              el("div", { className: "field" }, [el("label", { for: "si-lon", text: "Longitude" }), lonInput]),
            ]),
          ]),
        ]),
      );

      const submitBtn = el(
        "button",
        { type: "submit", className: "btn btn-primary", disabled: modal.saving },
        [
          iconEl("qr-code", "icon-sm"),
          modal.saving ? "Creating Invite\u2026" : "Generate Single-Use Shop Invite",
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

    function renderHumanMemberPicker(opts) {
      const members = getVerifiedMerchantMembers();
      let currentSearch = String(opts.searchValue || "");
      let currentSelected = String(opts.selectedPubkey || "").trim().toLowerCase();

      const picker = el("div", { className: "member-picker" });
      const searchIn = el("input", {
        id: opts.inputId || "drawer-member-picker-search",
        className: "input",
        type: "search",
        placeholder: "Search Verified Merchants by name or @handle\u2026",
        value: currentSearch,
        disabled: Boolean(opts.disabled),
      });

      const resultsHost = el("div");
      const manualPubIn = el("input", {
        className: "input input-mono",
        type: "text",
        placeholder: "64-hex Verified Merchant public key",
        value: currentSelected,
        disabled: Boolean(opts.disabled),
      });

      function renderPickerResults() {
        const query = currentSearch.trim().toLowerCase();
        const filtered = members.filter(function (vm) {
          if (!query) return true;
          const npub = pubkeyHexToNpub(vm.pubkey).toLowerCase();
          return (
            String(vm.display_name || "").toLowerCase().includes(query) ||
            String(vm.primary_handle || "").toLowerCase().includes(query) ||
            String(vm.nip05 || "").toLowerCase().includes(query) ||
            npub.includes(query) ||
            vm.pubkey.includes(query)
          );
        });

        if (filtered.length === 0) {
          resultsHost.replaceChildren(
            el("div", { className: "field-hint" }, [
              members.length === 0
                ? "No Verified Merchant members in the roster yet. Grant the Verified Merchant role in Users or enter a key below."
                : "No Verified Merchants match your search.",
            ]),
          );
          return;
        }

        const list = el("div", {
          className: "member-picker-list",
          role: "listbox",
          "aria-label": "Choose a Verified Merchant member",
        });
        for (let i = 0; i < filtered.length; i += 1) {
          const vm = filtered[i];
          const isSelected = currentSelected === vm.pubkey;
          const optBtn = el(
            "button",
            {
              type: "button",
              role: "option",
              "aria-selected": isSelected ? "true" : "false",
              className: isSelected ? "member-picker-option is-selected" : "member-picker-option",
              disabled: Boolean(opts.disabled),
            },
            [
              renderIdentityLockup({
                pubkey: vm.pubkey,
                displayName: vm.display_name,
                handle: vm.primary_handle,
                nip05: vm.nip05,
                avatarSha256: vm.avatar_sha256,
                size: "sm",
                hideCopy: true,
              }),
              el("div", { className: "merchant-meta" }, [
                memberHasStorefront(vm) ? el("span", { className: "pill pill-neutral", text: "Has pin" }) : null,
                isSelected ? iconEl("check-circle", "icon-sm icon-positive") : null,
              ]),
            ],
          );
          optBtn.addEventListener("click", function () {
            currentSelected = vm.pubkey;
            manualPubIn.value = vm.pubkey;
            opts.onSelectPubkey(vm.pubkey);
            renderPickerResults();
          });
          list.appendChild(optBtn);
        }
        resultsHost.replaceChildren(list);
      }

      searchIn.addEventListener("input", function () {
        currentSearch = searchIn.value;
        opts.onSearchChange(currentSearch);
        renderPickerResults();
      });

      manualPubIn.addEventListener("input", function () {
        currentSelected = manualPubIn.value.trim().toLowerCase();
        opts.onSelectPubkey(currentSelected);
        renderPickerResults();
      });

      renderPickerResults();
      picker.appendChild(searchIn);
      picker.appendChild(resultsHost);
      picker.appendChild(
        el("details", { className: "tech-details" }, [
          el("summary", { text: "Enter public key manually" }),
          el("div", { className: "tech-details-body" }, [manualPubIn]),
        ]),
      );

      return picker;
    }

    function mountDrawerMiniMap(cfg, lat, lon, allowPick, onPick) {
      const preset = root.KijijiMapPicker.getRadiusPreset((cfg && cfg.radius_meters) || 5000);
      window.setTimeout(function () {
        const host = document.getElementById("drawer-mini-map-host");
        if (!host || !state.merchantDrawer) return;
        if (state.drawerMapPicker) {
          state.drawerMapPicker.destroy();
          state.drawerMapPicker = null;
        }
        state.drawerMapPicker = root.KijijiMapPicker.createMapPicker(host, {
          mini: true,
          centerLat: Number((cfg && cfg.center_lat) || lat),
          centerLon: Number((cfg && cfg.center_lon) || lon),
          radiusMeters: Number((cfg && cfg.radius_meters) || 5000),
          minZoom: preset.minZoom,
          defaultZoom: preset.defaultZoom,
          maxZoom: preset.maxZoom,
          zoom: preset.defaultZoom,
          tileProxyEnabled: !cfg || cfg.tile_proxy_enabled !== false,
          allowPick: Boolean(allowPick),
          pickMode: "storefront",
          pickedPin: { lat, lon },
          pins: getMapPins(),
          onPickLocation: onPick,
        });
      }, 0);
    }

    function renderMerchantInspectorDrawer(perms) {
      const d = state.merchantDrawer;
      if (!d) return null;

      const cfg = state.mapConfig || {
        center_lat: d.lat || DEFAULT_MAP_CENTER_LAT,
        center_lon: d.lon || DEFAULT_MAP_CENTER_LON,
        radius_meters: 5000,
        tile_proxy_enabled: true,
      };

      const backdrop = el("div", { className: "inspector-backdrop" });
      backdrop.addEventListener("click", function (evt) {
        if (evt.target === backdrop && !d.saving) {
          closeMerchantDrawer();
        }
      });

      const drawerEl = el("aside", {
        className: "inspector-drawer",
        role: "dialog",
        "aria-modal": "true",
        "aria-labelledby": "merchant-drawer-title",
        tabindex: "-1",
      });

      const closeBtn = el(
        "button",
        {
          type: "button",
          className: "btn btn-ghost btn-sm",
          disabled: d.saving,
          "aria-label": "Close inspector",
        },
        iconEl("close", "icon-sm"),
      );
      closeBtn.addEventListener("click", function () {
        if (!d.saving) closeMerchantDrawer();
      });

      const body = el("div", { className: "inspector-body" });
      const footerActions = [];

      if (d.kind === "verified" || d.kind === "new_pin") {
        const isNew = d.kind === "new_pin";
        const m = d.merchant || {};
        drawerEl.appendChild(
          el("div", { className: "inspector-header" }, [
            el("div", null, [
              el("h2", { id: "merchant-drawer-title", className: "card-title" }, [
                iconEl("market-stall"),
                isNew ? "Add Verified Map Pin" : d.shop_name || m.shop_name || "Manage Shop",
              ]),
              el("p", {
                className: "card-subtitle",
                text: isNew
                  ? "Attach a map pin to an existing Verified Merchant."
                  : m.has_storefront
                    ? "Update shop details, adjust the map pin, or change visibility."
                    : "This Verified Merchant does not have a map pin yet.",
              }),
            ]),
            closeBtn,
          ]),
        );

        if (d.error) {
          body.appendChild(
            el("div", { className: "banner banner-danger", role: "alert" }, [
              iconEl("alert-circle", "icon-sm icon-danger"),
              el("span", { text: d.error }),
            ]),
          );
        }

        // Owner section
        const ownerSection = el("div", { className: "inspector-section" }, [
          el("span", { className: "inspector-section-label", text: "Shop Owner" }),
        ]);
        if (isNew) {
          ownerSection.appendChild(
            renderHumanMemberPicker({
              inputId: "drawer-new-pin-member-search",
              searchValue: d.memberSearch,
              selectedPubkey: d.shop_pubkey,
              disabled: !perms.canWriteMerchants || d.saving,
              onSearchChange(val) {
                d.memberSearch = val;
              },
              onSelectPubkey(pk) {
                d.shop_pubkey = pk;
              },
            }),
          );
        } else {
          ownerSection.appendChild(
            renderIdentityLockup({
              pubkey: m.shop_pubkey,
              displayName: m.display_name,
              handle: m.primary_handle,
              nip05: m.nip05,
              avatarSha256: m.avatar_sha256,
              size: "lg",
            }),
          );
        }
        body.appendChild(ownerSection);

        // Editable shop details
        const detailsSection = el("div", { className: "inspector-section" }, [
          el("span", { className: "inspector-section-label", text: "Shop Details" }),
        ]);

        const nameInput = el("input", {
          id: "drawer-sf-name",
          className: "input",
          type: "text",
          maxlength: "64",
          required: true,
          disabled: !perms.canWriteMerchants || d.saving,
          placeholder: "e.g. Mama Asha Bakery",
          value: d.shop_name,
        });
        nameInput.addEventListener("input", function () {
          d.shop_name = nameInput.value;
        });

        const catSelect = el("select", {
          id: "drawer-sf-category",
          className: "select",
          disabled: !perms.canWriteMerchants || d.saving,
        });
        let foundCat = false;
        for (let i = 0; i < SHOP_CATEGORIES.length; i += 1) {
          const c = SHOP_CATEGORIES[i];
          if (c.id === d.shop_category) foundCat = true;
          catSelect.appendChild(el("option", { value: c.id, selected: c.id === d.shop_category, text: c.label }));
        }
        if (!foundCat && d.shop_category) {
          catSelect.appendChild(el("option", { value: d.shop_category, selected: true, text: d.shop_category }));
        }
        catSelect.addEventListener("change", function () {
          d.shop_category = catSelect.value;
        });

        const landmarkInput = el("input", {
          id: "drawer-sf-landmark",
          className: "input",
          type: "text",
          maxlength: "96",
          required: true,
          disabled: !perms.canWriteMerchants || d.saving,
          placeholder: "e.g. Corner of Market St & Main Road",
          value: d.landmark_label,
        });
        landmarkInput.addEventListener("input", function () {
          d.landmark_label = landmarkInput.value;
        });

        detailsSection.appendChild(
          el("div", { className: "field" }, [el("label", { for: "drawer-sf-name", text: "Shop Name" }), nameInput]),
        );
        detailsSection.appendChild(
          el("div", { className: "field" }, [el("label", { for: "drawer-sf-category", text: "Category" }), catSelect]),
        );
        detailsSection.appendChild(
          el("div", { className: "field" }, [
            el("label", { for: "drawer-sf-landmark", text: "Public Landmark / Street" }),
            landmarkInput,
          ]),
        );
        body.appendChild(detailsSection);

        // Mini-map pin picker + visibility toggle
        const mapSection = el("div", { className: "inspector-section" }, [
          el("span", { className: "inspector-section-label", text: "Map Location" }),
          el("div", { id: "drawer-mini-map-host" }),
        ]);

        const pubCheck = el("input", {
          id: "drawer-sf-publish",
          type: "checkbox",
          checked: d.publish_public_pin,
          disabled: !perms.canWriteMerchants || d.saving,
        });
        pubCheck.addEventListener("change", function () {
          d.publish_public_pin = pubCheck.checked;
        });
        mapSection.appendChild(
          el("label", { className: "toggle-row", for: "drawer-sf-publish" }, [
            el("div", null, [
              el("div", { className: "toggle-title", text: "Show on community map" }),
              el("div", {
                className: "toggle-desc",
                text: "Display this verified shop pin to community members.",
              }),
            ]),
            pubCheck,
          ]),
        );
        body.appendChild(mapSection);

        // Collapsible Technical Details (OSM ID, coords, pubkey)
        const latIn = el("input", {
          id: "drawer-sf-lat",
          className: "input input-mono",
          type: "number",
          step: "0.00001",
          disabled: !perms.canWriteMerchants || d.saving,
          value: Number(d.lat).toFixed(5),
        });
        const lonIn = el("input", {
          id: "drawer-sf-lon",
          className: "input input-mono",
          type: "number",
          step: "0.00001",
          disabled: !perms.canWriteMerchants || d.saving,
          value: Number(d.lon).toFixed(5),
        });
        latIn.addEventListener("input", function () {
          const v = Number.parseFloat(latIn.value);
          if (Number.isFinite(v)) {
            d.lat = v;
            if (state.drawerMapPicker) state.drawerMapPicker.setState({ pickedPin: { lat: d.lat, lon: d.lon } });
          }
        });
        lonIn.addEventListener("input", function () {
          const v = Number.parseFloat(lonIn.value);
          if (Number.isFinite(v)) {
            d.lon = v;
            if (state.drawerMapPicker) state.drawerMapPicker.setState({ pickedPin: { lat: d.lat, lon: d.lon } });
          }
        });
        const osmIn = el("input", {
          id: "drawer-sf-osm",
          className: "input input-mono",
          type: "number",
          min: "1",
          placeholder: "Optional OpenStreetMap Node ID",
          disabled: !perms.canWriteMerchants || d.saving,
          value: d.osm_node_id,
        });
        osmIn.addEventListener("input", function () {
          d.osm_node_id = osmIn.value;
        });

        body.appendChild(
          el("details", { className: "tech-details" }, [
            el("summary", { text: "Technical details" }),
            el("div", { className: "tech-details-body" }, [
              el("div", { className: "form-grid-2" }, [
                el("div", { className: "field" }, [el("label", { for: "drawer-sf-lat", text: "Latitude" }), latIn]),
                el("div", { className: "field" }, [el("label", { for: "drawer-sf-lon", text: "Longitude" }), lonIn]),
              ]),
              el("div", { className: "field" }, [
                el("label", { for: "drawer-sf-osm", text: "OpenStreetMap Node ID (Optional)" }),
                osmIn,
              ]),
              d.shop_pubkey
                ? el("div", { className: "mono", text: "Pubkey: " + d.shop_pubkey })
                : null,
            ]),
          ]),
        );

        // Guarded Remove Map Pin
        if (!isNew && d.has_storefront && perms.canWriteMerchants) {
          const dangerSection = el("div", { className: "inspector-section" });
          if (!d.confirmRemove) {
            const rmBtn = el(
              "button",
              { type: "button", className: "btn btn-danger btn-sm", disabled: d.saving },
              [iconEl("trash", "icon-sm icon-danger"), "Remove Map Pin"],
            );
            rmBtn.addEventListener("click", function () {
              d.confirmRemove = true;
              render();
            });
            dangerSection.appendChild(el("div", { className: "btn-row" }, [rmBtn]));
          } else {
            const confirmDelBtn = el(
              "button",
              { type: "button", className: "btn btn-danger-solid btn-sm", disabled: d.saving },
              [iconEl("trash", "icon-sm icon-on-dark"), d.saving ? "Removing\u2026" : "Confirm Remove Pin"],
            );
            confirmDelBtn.addEventListener("click", async function () {
              if (d.saving) return;
              d.saving = true;
              d.error = null;
              render();
              try {
                await api.deleteMerchantStorefront(d.shop_pubkey);
                showToast("Removed map pin for " + (d.shop_name || "merchant"), "positive");
                await loadMapAndMerchants();
                closeMerchantDrawer();
              } catch (err) {
                d.error = err ? err.message : "Could not remove map pin";
                d.saving = false;
                render();
              }
            });
            const keepBtn = el("button", {
              type: "button",
              className: "btn btn-ghost btn-sm",
              disabled: d.saving,
              text: "Keep Pin",
            });
            keepBtn.addEventListener("click", function () {
              d.confirmRemove = false;
              render();
            });
            dangerSection.appendChild(
              el("div", { className: "inline-reason-drawer inline-reason-drawer-danger" }, [
                el("strong", { text: "Remove this shop's pin from the community map?" }),
                el("span", {
                  className: "field-hint",
                  text: "The member keeps their Verified Merchant role, and you can add a pin again anytime.",
                }),
                el("div", { className: "btn-row" }, [confirmDelBtn, keepBtn]),
              ]),
            );
          }
          body.appendChild(dangerSection);
        }

        if (perms.canWriteMerchants) {
          const saveBtn = el(
            "button",
            { type: "button", className: "btn btn-primary", disabled: d.saving },
            [iconEl("check-circle", "icon-sm"), d.saving ? "Saving\u2026" : "Save Map Pin"],
          );
          saveBtn.addEventListener("click", async function () {
            if (d.saving) return;
            if (!d.shop_pubkey || !HEX64_RE.test(d.shop_pubkey.toLowerCase())) {
              d.error = "Select a Verified Merchant member first.";
              render();
              return;
            }
            if (!String(d.shop_name || "").trim() || !String(d.landmark_label || "").trim()) {
              d.error = "Shop name and public landmark are required.";
              render();
              return;
            }
            d.saving = true;
            d.error = null;
            render();
            try {
              await api.putMerchantStorefront(d.shop_pubkey, {
                public_shop_lat_e5: Math.round(Number(d.lat) * 100000),
                public_shop_lon_e5: Math.round(Number(d.lon) * 100000),
                landmark_label: d.landmark_label.trim(),
                shop_name: d.shop_name.trim(),
                shop_category: d.shop_category,
                publish_public_pin: d.publish_public_pin,
                osm_node_id: d.osm_node_id,
              });
              showToast("Verified map pin saved", "positive");
              await loadMapAndMerchants();
              closeMerchantDrawer();
            } catch (err) {
              d.error = err ? err.message : "Could not save map pin";
              d.saving = false;
              render();
            }
          });
          footerActions.push(saveBtn);
        }

        const cancelBtn = el("button", { type: "button", className: "btn btn-ghost", text: "Close" });
        cancelBtn.addEventListener("click", function () {
          if (!d.saving) closeMerchantDrawer();
        });
        footerActions.push(cancelBtn);

        mountDrawerMiniMap(cfg, d.lat, d.lon, perms.canWriteMerchants, function (lat, lon) {
          d.lat = lat;
          d.lon = lon;
          const l1 = document.getElementById("drawer-sf-lat");
          const l2 = document.getElementById("drawer-sf-lon");
          if (l1) l1.value = lat.toFixed(5);
          if (l2) l2.value = lon.toFixed(5);
        });
      } else if (d.kind === "nearby") {
        const osm = d.osm;
        const isLinked = Boolean(osm.linked_to_merchant_pubkey);
        drawerEl.appendChild(
          el("div", { className: "inspector-header" }, [
            el("div", null, [
              el("h2", { id: "merchant-drawer-title", className: "card-title" }, [
                iconEl("globe"),
                osm.name,
              ]),
              el("p", {
                className: "card-subtitle",
                text: isLinked
                  ? "Linked to a Verified Kijiji Merchant."
                  : "Nearby Bitcoin shop discovered from OpenStreetMap (unclaimed).",
              }),
            ]),
            closeBtn,
          ]),
        );

        if (d.error) {
          body.appendChild(
            el("div", { className: "banner banner-danger", role: "alert" }, [
              iconEl("alert-circle", "icon-sm icon-danger"),
              el("span", { text: d.error }),
            ]),
          );
        }

        const infoTags = [el("span", { className: "pill pill-neutral", text: categoryLabel(osm.category) })];
        if (osm.accepts_lightning) infoTags.push(el("span", { className: "pill pill-gold", text: "Lightning" }));
        if (osm.accepts_onchain) infoTags.push(el("span", { className: "pill pill-bitcoin", text: "On-chain" }));

        body.appendChild(
          el("div", { className: "inspector-section" }, [
            el("div", { className: "merchant-meta" }, infoTags),
            osm.neighborhood
              ? el("div", { className: "merchant-detail-line" }, [iconEl("location", "icon-sm"), osm.neighborhood])
              : null,
            osm.opening_hours
              ? el("div", { className: "merchant-detail-line" }, [iconEl("clock", "icon-sm"), osm.opening_hours])
              : null,
            el("div", { id: "drawer-mini-map-host" }),
          ]),
        );

        if (isLinked) {
          const linkedOwner = findMemberByPubkey(osm.linked_to_merchant_pubkey);
          body.appendChild(
            el("div", { className: "inspector-section" }, [
              el("span", { className: "inspector-section-label", text: "Linked Kijiji Owner" }),
              renderIdentityLockup({
                pubkey: osm.linked_to_merchant_pubkey,
                displayName: linkedOwner ? linkedOwner.display_name : null,
                handle: linkedOwner ? linkedOwner.primary_handle : null,
                nip05: linkedOwner ? linkedOwner.nip05 : null,
                avatarSha256: linkedOwner ? linkedOwner.avatar_sha256 : null,
                size: "md",
              }),
            ]),
          );
        } else if (perms.canWriteMerchants && osm.osm_node_id) {
          const inviteBtn = el("button", { type: "button", className: "btn btn-primary" }, [
            iconEl("qr-code", "icon-sm"),
            "Create Shop-Linked QR Invite",
          ]);
          inviteBtn.addEventListener("click", function () {
            const priorTrigger = state.lastDialogTriggerEl;
            if (state.drawerMapPicker) {
              state.drawerMapPicker.destroy();
              state.drawerMapPicker = null;
            }
            state.merchantDrawer = null;
            openShopInviteModal(osm, priorTrigger);
          });

          const actionsSec = el("div", { className: "inspector-section" }, [
            el("span", { className: "inspector-section-label", text: "Onboard Shop Owner" }),
            el("p", {
              className: "field-hint",
              text: "Invite the real shop owner with a single-use QR code, or link this map pin to a Verified Merchant already in your community.",
            }),
            el("div", { className: "btn-row" }, [inviteBtn]),
          ]);

          const mergeBtn = el(
            "button",
            {
              type: "button",
              className: "btn btn-secondary",
              disabled: d.saving || !HEX64_RE.test(String(d.selectedPubkey || "").toLowerCase()),
            },
            [iconEl("link", "icon-sm"), d.saving ? "Linking\u2026" : "Link & Merge Map Pin"],
          );

          const linkSec = el("div", { className: "inspector-section" }, [
            el("span", { className: "inspector-section-label", text: "Link to Existing Member" }),
            renderHumanMemberPicker({
              inputId: "drawer-link-member-search",
              searchValue: d.memberSearch,
              selectedPubkey: d.selectedPubkey,
              disabled: d.saving,
              onSearchChange(val) {
                d.memberSearch = val;
              },
              onSelectPubkey(pk) {
                d.selectedPubkey = pk;
                mergeBtn.disabled = d.saving || !HEX64_RE.test(String(pk || "").toLowerCase());
              },
            }),
          ]);
          mergeBtn.addEventListener("click", async function () {
            if (d.saving) return;
            d.saving = true;
            d.error = null;
            render();
            try {
              await api.putMerchantStorefront(d.selectedPubkey, {
                public_shop_lat_e5: Math.round(osm.lat * 100000),
                public_shop_lon_e5: Math.round(osm.lon * 100000),
                landmark_label: osm.neighborhood || osm.name,
                shop_name: osm.name,
                shop_category: osm.category || "merchant",
                publish_public_pin: true,
                osm_node_id: osm.osm_node_id,
              });
              showToast("Merged " + osm.name + " into Verified Shops", "positive");
              await loadMapAndMerchants();
              closeMerchantDrawer();
            } catch (err) {
              d.error = err ? err.message : "Could not link merchant";
              d.saving = false;
              render();
            }
          });
          linkSec.appendChild(el("div", { className: "btn-row" }, [mergeBtn]));
          body.appendChild(actionsSec);
          body.appendChild(linkSec);
        }

        body.appendChild(
          el("details", { className: "tech-details" }, [
            el("summary", { text: "Technical details" }),
            el("div", { className: "tech-details-body mono" }, [
              osm.osm_node_id ? el("div", { text: "OpenStreetMap Node: #" + String(osm.osm_node_id) }) : null,
              Number.isFinite(osm.lat) && Number.isFinite(osm.lon)
                ? el("div", { text: "Coords: " + osm.lat.toFixed(5) + ", " + osm.lon.toFixed(5) })
                : null,
            ]),
          ]),
        );

        const doneBtn = el("button", { type: "button", className: "btn btn-ghost", text: "Close" });
        doneBtn.addEventListener("click", closeMerchantDrawer);
        footerActions.push(doneBtn);

        if (Number.isFinite(osm.lat) && Number.isFinite(osm.lon)) {
          mountDrawerMiniMap(cfg, osm.lat, osm.lon, false, null);
        }
      } else if (d.kind === "claim") {
        const claim = d.claim;
        drawerEl.appendChild(
          el("div", { className: "inspector-header" }, [
            el("div", null, [
              el("h2", { id: "merchant-drawer-title", className: "card-title" }, [
                iconEl("checklist"),
                claim.requested_shop_name || "Review Shop Claim",
              ]),
              el("p", {
                className: "card-subtitle",
                text: d.isOsm
                  ? "Claim for an existing OpenStreetMap shop pin."
                  : "Request to verify and pin a new community shop.",
              }),
            ]),
            closeBtn,
          ]),
        );

        if (d.error) {
          body.appendChild(
            el("div", { className: "banner banner-danger", role: "alert" }, [
              iconEl("alert-circle", "icon-sm icon-danger"),
              el("span", { text: d.error }),
            ]),
          );
        }

        // Claimant IdentityLockup
        const claimantMember = findMemberByPubkey(claim.claimant_pubkey);
        body.appendChild(
          el("div", { className: "inspector-section" }, [
            el("span", { className: "inspector-section-label", text: "Claimant" }),
            renderIdentityLockup({
              pubkey: claim.claimant_pubkey,
              displayName: claim.claimant_display_name,
              handle: claim.claimant_handle || (claimantMember ? claimantMember.primary_handle : null),
              nip05: claim.claimant_nip05,
              avatarSha256: claim.claimant_avatar_sha256,
              size: "lg",
            }),
          ]),
        );

        // Private Steward Note (calm muted line if empty)
        const noteSec = el("div", { className: "inspector-section" }, [
          el("span", { className: "inspector-section-label", text: "Private Steward Note" }),
          claim.steward_note
            ? el("div", { className: "steward-note-box" }, [
                el("div", { className: "steward-note-label" }, [
                  iconEl("shield", "icon-sm"),
                  "Visible only to Stewards",
                ]),
                el("div", { className: "steward-note-text", text: claim.steward_note }),
              ])
            : el("p", { className: "steward-note-empty", text: "No private steward note was included with this claim." }),
        ]);
        body.appendChild(noteSec);

        // Requested Shop Details & Mini-Map
        const shopSec = el("div", { className: "inspector-section" }, [
          el("span", { className: "inspector-section-label", text: "Requested Shop & Pin" }),
        ]);

        if (d.isOsm) {
          shopSec.appendChild(
            el("div", { className: "merchant-meta" }, [
              el("span", { className: "pill pill-neutral", text: categoryLabel(claim.requested_category) }),
              el("span", { className: "pill pill-positive", text: "Map Pin Verified" }),
            ]),
          );
          if (claim.requested_landmark) {
            shopSec.appendChild(
              el("div", { className: "merchant-detail-line" }, [
                iconEl("location", "icon-sm"),
                claim.requested_landmark,
              ]),
            );
          }
        } else {
          const cNameIn = el("input", {
            id: "drawer-claim-name",
            className: "input",
            type: "text",
            maxlength: "64",
            required: true,
            disabled: d.saving,
            value: d.shop_name,
          });
          cNameIn.addEventListener("input", function () {
            d.shop_name = cNameIn.value;
          });

          const cCatSel = el("select", { id: "drawer-claim-cat", className: "select", disabled: d.saving });
          let foundCat = false;
          for (let i = 0; i < SHOP_CATEGORIES.length; i += 1) {
            const c = SHOP_CATEGORIES[i];
            if (c.id === d.shop_category) foundCat = true;
            cCatSel.appendChild(el("option", { value: c.id, selected: c.id === d.shop_category, text: c.label }));
          }
          if (!foundCat && d.shop_category) {
            cCatSel.appendChild(el("option", { value: d.shop_category, selected: true, text: d.shop_category }));
          }
          cCatSel.addEventListener("change", function () {
            d.shop_category = cCatSel.value;
          });

          const cLmIn = el("input", {
            id: "drawer-claim-landmark",
            className: "input",
            type: "text",
            maxlength: "96",
            required: true,
            disabled: d.saving,
            value: d.landmark_label,
          });
          cLmIn.addEventListener("input", function () {
            d.landmark_label = cLmIn.value;
          });

          shopSec.appendChild(
            el("div", { className: "field" }, [el("label", { for: "drawer-claim-name", text: "Shop Name" }), cNameIn]),
          );
          shopSec.appendChild(
            el("div", { className: "field" }, [el("label", { for: "drawer-claim-cat", text: "Category" }), cCatSel]),
          );
          shopSec.appendChild(
            el("div", { className: "field" }, [
              el("label", { for: "drawer-claim-landmark", text: "Public Landmark / Street" }),
              cLmIn,
            ]),
          );
          shopSec.appendChild(
            el("span", { className: "field-hint", text: "Click the map below to confirm the shop's public pin." }),
          );
        }

        shopSec.appendChild(el("div", { id: "drawer-mini-map-host" }));
        body.appendChild(shopSec);

        // Optional approval note + Mandatory Anti-Hijack confirmation checkbox
        const approvalNoteIn = el("input", {
          id: "drawer-claim-note",
          className: "input",
          type: "text",
          maxlength: "280",
          disabled: d.saving,
          placeholder: "Optional approval note (e.g. Confirmed in person at shop)",
          value: d.review_reason,
        });
        approvalNoteIn.addEventListener("input", function () {
          d.review_reason = approvalNoteIn.value;
        });

        const approveBtn = el(
          "button",
          {
            type: "button",
            className: "btn btn-primary",
            disabled: d.saving || !d.antiHijackConfirmed,
          },
          [
            iconEl("check-circle", "icon-sm"),
            d.saving ? "Approving\u2026" : "Approve & Publish Pin",
          ],
        );

        const antiHijackCb = el("input", {
          id: "claim-anti-hijack-check",
          type: "checkbox",
          checked: Boolean(d.antiHijackConfirmed),
          disabled: d.saving,
        });
        antiHijackCb.addEventListener("change", function () {
          d.antiHijackConfirmed = antiHijackCb.checked;
          approveBtn.disabled = d.saving || !d.antiHijackConfirmed;
        });

        body.appendChild(
          el("div", { className: "inspector-section" }, [
            el("div", { className: "field" }, [
              el("label", { for: "drawer-claim-note", text: "Steward Review Note (Optional)" }),
              approvalNoteIn,
            ]),
            el("label", { className: "anti-hijack-box", for: "claim-anti-hijack-check" }, [
              antiHijackCb,
              el("span", {
                text: "I verified in person or via a trusted steward that this member truly owns this shop",
              }),
            ]),
          ]),
        );

        // Inline Reject section
        if (d.rejectMode) {
          const rejReasonIn = el("input", {
            id: "drawer-reject-reason",
            className: "input",
            type: "text",
            maxlength: "280",
            disabled: d.saving,
            placeholder: "Short reason required (e.g. Could not verify ownership in person)",
            value: d.rejectReason,
          });
          rejReasonIn.addEventListener("input", function () {
            d.rejectReason = rejReasonIn.value;
          });

          const confirmRejBtn = el(
            "button",
            { type: "button", className: "btn btn-danger-solid btn-sm", disabled: d.saving },
            [iconEl("block", "icon-sm icon-on-dark"), d.saving ? "Rejecting\u2026" : "Confirm Reject"],
          );
          confirmRejBtn.addEventListener("click", async function () {
            const reason = String(d.rejectReason || "").trim();
            if (!reason) {
              d.error = "Enter a short rejection reason first.";
              render();
              return;
            }
            d.saving = true;
            d.error = null;
            render();
            try {
              await api.rejectMerchantClaim(claim.claim_id, reason);
              showToast("Rejected claim for " + (claim.requested_shop_name || "shop"), "positive");
              await loadMerchantClaims(false);
              closeMerchantDrawer();
            } catch (err) {
              d.error = err ? err.message : "Could not reject claim";
              d.saving = false;
              render();
            }
          });

          const cancelRejBtn = el("button", {
            type: "button",
            className: "btn btn-ghost btn-sm",
            disabled: d.saving,
            text: "Cancel",
          });
          cancelRejBtn.addEventListener("click", function () {
            d.rejectMode = false;
            d.rejectReason = "";
            render();
          });

          body.appendChild(
            el("div", { className: "inline-reason-drawer inline-reason-drawer-danger" }, [
              el("strong", { text: "Reject Shop Claim" }),
              rejReasonIn,
              el("div", { className: "btn-row" }, [confirmRejBtn, cancelRejBtn]),
            ]),
          );
        }

        // Collapsible Technical details
        const claimCoordsEl = el("div", {
          id: "drawer-claim-coords",
          text: "Coords: " + Number(d.lat).toFixed(5) + ", " + Number(d.lon).toFixed(5),
        });
        body.appendChild(
          el("details", { className: "tech-details" }, [
            el("summary", { text: "Technical details" }),
            el("div", { className: "tech-details-body mono" }, [
              el("div", { text: "Claim ID: " + String(claim.claim_id) }),
              d.isOsm ? el("div", { text: "OpenStreetMap Node: #" + String(claim.osm_node_id) }) : null,
              claimCoordsEl,
              el("div", { text: "Submitted: " + formatUnixTime(claim.created_at_unix) }),
            ]),
          ]),
        );

        approveBtn.addEventListener("click", async function () {
          if (d.saving || !d.antiHijackConfirmed) return;
          d.saving = true;
          d.error = null;
          render();
          try {
            const payload = {};
            if (!d.isOsm) {
              payload.public_shop_lat_e5 = Math.round(Number(d.lat) * 100000);
              payload.public_shop_lon_e5 = Math.round(Number(d.lon) * 100000);
              payload.shop_name = d.shop_name;
              payload.shop_category = d.shop_category;
              payload.landmark_label = d.landmark_label;
            }
            if (d.review_reason && d.review_reason.trim()) {
              payload.review_reason = d.review_reason.trim();
            }
            const res = await api.approveMerchantClaim(claim.claim_id, payload);
            const competing = Number(res && res.competing_rejected_count) || 0;
            showToast(
              "Approved " +
                (d.shop_name || claim.requested_shop_name) +
                (competing > 0 ? " (" + String(competing) + " competing claim(s) closed)" : ""),
              "positive",
            );
            const refreshJobs = [loadMapAndMerchants()];
            if (perms.canViewMembers) refreshJobs.push(loadMembersAndInvites(true));
            await Promise.all(refreshJobs);
            closeMerchantDrawer();
          } catch (err) {
            d.error = err ? err.message : "Could not approve merchant claim";
            d.saving = false;
            render();
          }
        });

        const rejectToggleBtn = el(
          "button",
          { type: "button", className: "btn btn-danger", disabled: d.saving },
          [iconEl("block", "icon-sm icon-danger"), d.rejectMode ? "Hide Reject" : "Reject"],
        );
        rejectToggleBtn.addEventListener("click", function () {
          d.rejectMode = !d.rejectMode;
          d.rejectReason = "";
          render();
        });

        footerActions.push(approveBtn, rejectToggleBtn);

        mountDrawerMiniMap(cfg, d.lat, d.lon, !d.isOsm, function (lat, lon) {
          d.lat = lat;
          d.lon = lon;
          claimCoordsEl.textContent = "Coords: " + Number(lat).toFixed(5) + ", " + Number(lon).toFixed(5);
        });
      }

      drawerEl.appendChild(body);
      drawerEl.appendChild(el("div", { className: "inspector-footer" }, footerActions));
      backdrop.appendChild(drawerEl);
      return backdrop;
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

      const pendingClaims = state.merchantClaims.filter(function (c) {
        return c.status === "pending";
      });
      const reviewedClaims = state.merchantClaims.filter(function (c) {
        return c.status !== "pending";
      });
      const unclaimedOsm = state.osmExternalMerchants.filter(function (m) {
        return !m.linked_to_merchant_pubkey;
      });
      const linkedOsmCount = state.osmExternalMerchants.length - unclaimedOsm.length;

      let activeSubTab = state.merchantSubTab;
      if (!perms.canWriteMerchants && activeSubTab === "claims") {
        activeSubTab = "verified";
      }

      // 1. 3 Calm Underline Sub-Tabs
      const subTabDefs = [];
      if (perms.canWriteMerchants) {
        subTabDefs.push({
          id: "claims",
          label: "Claims Queue",
          badge: pendingClaims.length,
        });
      }
      subTabDefs.push(
        {
          id: "verified",
          label: "Verified Shops (" + String(state.verifiedMerchants.length) + ")",
          badge: 0,
        },
        {
          id: "nearby",
          label: "Nearby Map Shops (" + String(unclaimedOsm.length) + ")",
          badge: 0,
        },
      );

      const subTabsBar = el(
        "div",
        { className: "merchant-subtabs", role: "tablist", "aria-label": "Merchant views" },
        subTabDefs.map(function (td) {
          const isActive = activeSubTab === td.id;
          const btnChildren = [el("span", { text: td.label })];
          if (td.badge > 0) {
            btnChildren.push(
              el("span", {
                className: "nav-tab-badge",
                "aria-label": String(td.badge) + " pending",
                text: String(td.badge),
              }),
            );
          }
          const btn = el(
            "button",
            {
              type: "button",
              role: "tab",
              "aria-selected": isActive ? "true" : "false",
              className: isActive ? "merchant-tab-btn is-active" : "merchant-tab-btn",
            },
            btnChildren,
          );
          btn.addEventListener("click", function () {
            state.merchantSubTab = td.id;
            state.merchantSubTabTouched = true;
            render();
          });
          return btn;
        }),
      );
      wrap.appendChild(subTabsBar);

      // 2. Single Clean Filter Bar (max 1 primary CTA)
      const searchInput = el("input", {
        id: "merchant-search-input",
        className: "input toolbar-search",
        type: "search",
        placeholder:
          activeSubTab === "claims"
            ? "Filter claims by shop, claimant name, or @handle\u2026"
            : activeSubTab === "nearby"
              ? "Filter nearby map shops by name, category, or area\u2026"
              : "Filter verified shops by name, owner, category, or landmark\u2026",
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

      const toolbarRight = [];
      if (activeSubTab === "claims" && perms.canWriteMerchants) {
        const refreshClaimsBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
          iconEl("refresh", "icon-sm"),
          "Refresh Queue",
        ]);
        refreshClaimsBtn.addEventListener("click", function () {
          loadMerchantClaims(false).then(render);
        });
        toolbarRight.push(refreshClaimsBtn);
      } else if (activeSubTab === "verified" && perms.canWriteMerchants) {
        const addPinBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
          iconEl("location", "icon-sm"),
          "Add Map Pin",
        ]);
        addPinBtn.addEventListener("click", function () {
          openVerifiedShopDrawer(null, addPinBtn);
        });
        const newInviteBtn = el("button", { type: "button", className: "btn btn-primary btn-sm" }, [
          iconEl("qr-code", "icon-sm"),
          "New Shop Invite",
        ]);
        newInviteBtn.addEventListener("click", function () {
          openShopInviteModal(null, newInviteBtn);
        });
        toolbarRight.push(addPinBtn, newInviteBtn);
      } else if (activeSubTab === "nearby") {
        if (linkedOsmCount > 0) {
          const showLinkedBtn = el("button", {
            type: "button",
            className: state.merchantsShowLinkedOsm ? "filter-pill is-active" : "filter-pill",
            text: state.merchantsShowLinkedOsm
              ? "Showing linked (" + String(linkedOsmCount) + ")"
              : "Show linked (" + String(linkedOsmCount) + ")",
          });
          showLinkedBtn.addEventListener("click", function () {
            state.merchantsShowLinkedOsm = !state.merchantsShowLinkedOsm;
            render();
          });
          toolbarRight.push(showLinkedBtn);
        }
        if (perms.canWriteMerchants) {
          const newInviteBtn = el("button", { type: "button", className: "btn btn-primary btn-sm" }, [
            iconEl("qr-code", "icon-sm"),
            "New Shop Invite",
          ]);
          newInviteBtn.addEventListener("click", function () {
            openShopInviteModal(null, newInviteBtn);
          });
          toolbarRight.push(newInviteBtn);
        }
      }

      wrap.appendChild(
        el("div", { className: "toolbar" }, [searchInput, el("div", { className: "btn-row" }, toolbarRight)]),
      );

      const query = state.merchantSearch.trim().toLowerCase();

      // 3. Sub-Tab Sheet Content
      if (activeSubTab === "claims" && perms.canWriteMerchants) {
        const filteredClaims = pendingClaims.filter(function (c) {
          if (!query) return true;
          const claimantMember = findMemberByPubkey(c.claimant_pubkey);
          const resolvedHandle = c.claimant_handle || (claimantMember ? claimantMember.primary_handle : "");
          const resolvedName = c.claimant_display_name || (claimantMember ? claimantMember.display_name : "");
          return (
            String(c.requested_shop_name || "").toLowerCase().includes(query) ||
            String(c.requested_category || "").toLowerCase().includes(query) ||
            String(c.requested_landmark || "").toLowerCase().includes(query) ||
            String(resolvedName || "").toLowerCase().includes(query) ||
            String(resolvedHandle || "").toLowerCase().includes(query) ||
            String(c.claimant_pubkey || "").toLowerCase().includes(query)
          );
        });

        const sheet = el("section", { className: "card card-flush" });
        if (filteredClaims.length === 0) {
          sheet.appendChild(
            el("div", { className: "empty-state" }, [
              iconEl("check-circle", "icon-xl icon-positive"),
              el("p", {
                text:
                  pendingClaims.length === 0
                    ? "No pending merchant claims right now."
                    : "No pending claims match your search.",
              }),
            ]),
          );
        } else {
          for (let i = 0; i < filteredClaims.length; i += 1) {
            const c = filteredClaims[i];
            const isOsm = c.osm_node_id !== null && c.osm_node_id !== undefined;
            const claimantMember = findMemberByPubkey(c.claimant_pubkey);
            const reviewBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
              "Review",
              iconEl("arrow-right", "icon-sm"),
            ]);
            reviewBtn.addEventListener("click", function () {
              openClaimDrawer(c, reviewBtn);
            });

            sheet.appendChild(
              el("div", { className: "merchant-row" }, [
                el("div", { className: "merchant-row-primary" }, [
                  renderIdentityLockup({
                    pubkey: c.claimant_pubkey,
                    displayName: c.claimant_display_name,
                    handle: c.claimant_handle || (claimantMember ? claimantMember.primary_handle : null),
                    nip05: c.claimant_nip05,
                    avatarSha256: c.claimant_avatar_sha256,
                    size: "lg",
                    hideCopy: true,
                    subtitle:
                      (c.requested_shop_name || "Unnamed Shop") +
                      (c.requested_landmark ? " \u00B7 " + c.requested_landmark : ""),
                  }),
                ]),
                el("div", { className: "merchant-row-meta" }, [
                  el("span", { className: "pill pill-neutral", text: categoryLabel(c.requested_category) }),
                  el("span", {
                    className: isOsm ? "pill pill-positive" : "pill pill-gold",
                    text: isOsm ? "Map Shop" : "New Shop",
                  }),
                  renderStatusInline("caution", "Waiting review"),
                  reviewBtn,
                ]),
              ]),
            );
          }
        }
        wrap.appendChild(sheet);

        if (reviewedClaims.length > 0) {
          const histSheet = el("section", { className: "card card-flush" });
          const toggleHistBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, [
            iconEl("history", "icon-sm"),
            (state.claimsShowHistory ? "Hide " : "Show ") +
              "Reviewed Claims (" +
              String(reviewedClaims.length) +
              ")",
          ]);
          toggleHistBtn.addEventListener("click", function () {
            state.claimsShowHistory = !state.claimsShowHistory;
            render();
          });
          histSheet.appendChild(
            el("div", { className: "card-header" }, [
              el("span", { className: "card-title", text: "Recently Reviewed" }),
              toggleHistBtn,
            ]),
          );
          if (state.claimsShowHistory) {
            for (let i = 0; i < reviewedClaims.length; i += 1) {
              const c = reviewedClaims[i];
              const claimantMember = findMemberByPubkey(c.claimant_pubkey);
              const statusVariant =
                c.status === "approved" ? "positive" : c.status === "rejected" ? "danger" : "neutral";
              const reviewerName = resolveIdentityDisplayName({
                displayName: c.reviewed_by_display_name,
                handle: c.reviewed_by_handle,
                fallback: c.reviewed_by_pubkey ? shortHex(c.reviewed_by_pubkey, 6, 4) : "Steward",
              });
              histSheet.appendChild(
                el("div", { className: "merchant-row" }, [
                  el("div", { className: "merchant-row-primary" }, [
                    renderIdentityLockup({
                      pubkey: c.claimant_pubkey,
                      displayName: c.claimant_display_name,
                      handle: c.claimant_handle || (claimantMember ? claimantMember.primary_handle : null),
                      avatarSha256: c.claimant_avatar_sha256,
                      size: "sm",
                      hideCopy: true,
                      subtitle: (c.requested_shop_name || "Shop Claim") + (c.review_reason ? " \u00B7 " + c.review_reason : ""),
                    }),
                  ]),
                  el("div", { className: "merchant-row-meta" }, [
                    renderStatusInline(statusVariant, c.status.charAt(0).toUpperCase() + c.status.slice(1)),
                    el("span", {
                      className: "field-hint",
                      text: reviewerName + " \u00B7 " + formatUnixTime(c.updated_at_unix),
                    }),
                  ]),
                ]),
              );
            }
          }
          wrap.appendChild(histSheet);
        }
      } else if (activeSubTab === "verified") {
        const filteredVerified = state.verifiedMerchants.filter(function (m) {
          if (!query) return true;
          return (
            m.shop_name.toLowerCase().includes(query) ||
            m.shop_category.toLowerCase().includes(query) ||
            m.landmark_label.toLowerCase().includes(query) ||
            String(m.display_name || "").toLowerCase().includes(query) ||
            String(m.primary_handle || "").toLowerCase().includes(query) ||
            m.shop_pubkey.toLowerCase().includes(query) ||
            (m.osm_node_id && String(m.osm_node_id).includes(query))
          );
        });

        const sheet = el("section", { className: "card card-flush" });
        if (filteredVerified.length === 0) {
          sheet.appendChild(
            el("div", { className: "empty-state" }, [
              iconEl("market-stall", "icon-xl"),
              el("p", {
                text:
                  state.verifiedMerchants.length === 0
                    ? "No verified community shops yet."
                    : "No verified shops match your search.",
              }),
            ]),
          );
        } else {
          for (let i = 0; i < filteredVerified.length; i += 1) {
            const m = filteredVerified[i];
            const ownerName = resolveIdentityDisplayName({
              displayName: m.display_name,
              handle: m.primary_handle,
              fallback: "Verified Merchant",
            });
            const statusVariant = !m.has_storefront
              ? "neutral"
              : m.publish_public_pin
                ? "positive"
                : "caution";
            const statusText = !m.has_storefront
              ? "No map pin"
              : m.publish_public_pin
                ? "On map"
                : "Pin hidden";

            const manageBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, [
              perms.canWriteMerchants ? "Manage" : "Details",
              iconEl("arrow-right", "icon-sm"),
            ]);
            manageBtn.addEventListener("click", function () {
              openVerifiedShopDrawer(m, manageBtn);
            });

            sheet.appendChild(
              el("div", { className: "merchant-row" }, [
                el("div", { className: "merchant-row-primary" }, [
                  el("div", { className: "id-avatar id-avatar-lg id-avatar-shop", "aria-hidden": "true" }, [
                    iconEl("market-stall"),
                  ]),
                  el("div", { className: "merchant-row-info" }, [
                    el("div", { className: "merchant-row-title-line" }, [
                      el("h4", { className: "merchant-name", text: m.shop_name }),
                      el("span", { className: "pill pill-neutral", text: categoryLabel(m.shop_category) }),
                    ]),
                    el("div", { className: "merchant-row-sub" }, [
                      el("span", { className: "merchant-owner-inline", text: ownerName }),
                      m.landmark_label ? el("span", { text: "\u00B7 " + m.landmark_label }) : null,
                    ]),
                  ]),
                ]),
                el("div", { className: "merchant-row-meta" }, [
                  renderStatusInline(statusVariant, statusText),
                  manageBtn,
                ]),
              ]),
            );
          }
        }
        wrap.appendChild(sheet);
      } else {
        // Nearby Map Shops (Unclaimed OpenStreetMap)
        const baseOsm = state.merchantsShowLinkedOsm ? state.osmExternalMerchants : unclaimedOsm;
        const filteredOsm = baseOsm.filter(function (m) {
          if (!query) return true;
          return (
            m.name.toLowerCase().includes(query) ||
            m.category.toLowerCase().includes(query) ||
            m.neighborhood.toLowerCase().includes(query) ||
            (m.osm_node_id && String(m.osm_node_id).includes(query))
          );
        });

        const sheet = el("section", { className: "card card-flush" });
        if (filteredOsm.length === 0) {
          sheet.appendChild(
            el("div", { className: "empty-state" }, [
              iconEl("globe", "icon-xl"),
              el("p", {
                text:
                  baseOsm.length === 0
                    ? "No unclaimed OpenStreetMap shops nearby. Run Sync OpenStreetMap in Map & Location to refresh."
                    : "No nearby shops match your search.",
              }),
            ]),
          );
        } else {
          for (let i = 0; i < filteredOsm.length; i += 1) {
            const m = filteredOsm[i];
            const isLinked = Boolean(m.linked_to_merchant_pubkey);
            const rowActions = [];

            if (!isLinked && perms.canWriteMerchants && m.osm_node_id) {
              const inviteBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, [
                iconEl("qr-code", "icon-sm"),
                "Invite",
              ]);
              inviteBtn.addEventListener("click", function () {
                openShopInviteModal(m, inviteBtn);
              });

              const linkBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
                "Link",
                iconEl("arrow-right", "icon-sm"),
              ]);
              linkBtn.addEventListener("click", function () {
                openNearbyShopDrawer(m, true, linkBtn);
              });
              rowActions.push(inviteBtn, linkBtn);
            } else {
              const viewBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, [
                "Details",
                iconEl("arrow-right", "icon-sm"),
              ]);
              viewBtn.addEventListener("click", function () {
                openNearbyShopDrawer(m, false, viewBtn);
              });
              rowActions.push(viewBtn);
            }

            const paymentNotes = [];
            if (m.accepts_lightning) paymentNotes.push("Lightning");
            if (m.accepts_onchain) paymentNotes.push("On-chain");

            sheet.appendChild(
              el("div", { className: "merchant-row" }, [
                el("div", { className: "merchant-row-primary" }, [
                  el("div", { className: "id-avatar id-avatar-lg id-avatar-shop", "aria-hidden": "true" }, [
                    iconEl("globe"),
                  ]),
                  el("div", { className: "merchant-row-info" }, [
                    el("div", { className: "merchant-row-title-line" }, [
                      el("h4", { className: "merchant-name", text: m.name }),
                      el("span", { className: "pill pill-neutral", text: categoryLabel(m.category) }),
                    ]),
                    el("div", { className: "merchant-row-sub" }, [
                      m.neighborhood ? el("span", { text: m.neighborhood }) : el("span", { text: "Nearby map location" }),
                      paymentNotes.length > 0 ? el("span", { text: "\u00B7 " + paymentNotes.join(" / ") }) : null,
                    ]),
                  ]),
                ]),
                el("div", { className: "merchant-row-meta" }, [
                  renderStatusInline(isLinked ? "positive" : "neutral", isLinked ? "Linked" : "Unclaimed"),
                  el("div", { className: "btn-row" }, rowActions),
                ]),
              ]),
            );
          }
        }
        wrap.appendChild(sheet);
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
              text: "Community member directory. Role updates and bans take effect immediately.",
            }),
          ]),
          refreshMembersBtn,
        ]),
      );

      const memberSearchInput = el("input", {
        id: "member-search-input",
        className: "input toolbar-search",
        type: "search",
        placeholder: "Filter by name, @handle, role, or public key\u2026",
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
        const dnText = String(m.display_name || "").toLowerCase();
        const hText = String(m.primary_handle || "").toLowerCase();
        const nip05Text = String(m.nip05 || "").toLowerCase();
        const npubText = pubkeyHexToNpub(m.pubkey || "").toLowerCase();
        return (
          String(m.pubkey || "").toLowerCase().includes(q) ||
          dnText.includes(q) ||
          hText.includes(q) ||
          nip05Text.includes(q) ||
          npubText.includes(q) ||
          rText.includes(q)
        );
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
          const memberLabel = resolveIdentityDisplayName({
            displayName: m.display_name,
            handle: m.primary_handle,
            fallback: shortHex(m.pubkey, 8, 6),
          });

          const memberCellChildren = [
            renderIdentityLockup({
              pubkey: m.pubkey,
              displayName: m.display_name,
              handle: m.primary_handle,
              nip05: m.nip05,
              avatarSha256: m.avatar_sha256,
              size: "md",
            }),
          ];
          if (memberHasStorefront(m)) {
            const viewShopLink = el("button", { type: "button", className: "btn-link-subtle" }, [
              iconEl("market-stall", "icon-sm"),
              "View shop \u2192",
            ]);
            viewShopLink.addEventListener("click", function () {
              state.merchantSubTab = "verified";
              state.merchantSubTabTouched = true;
              state.merchantSearch = m.primary_handle || m.display_name || m.pubkey;
              switchTab("merchants");
            });
            memberCellChildren.push(viewShopLink);
          }

          const rolesWrap = renderRoleTagGroup(normRoles, 2);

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
                iconEl(m.is_banned ? "check-circle" : "block", m.is_banned ? "icon-sm" : "icon-sm icon-danger"),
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
              el("td", null, el("div", { className: "member-cell-stack" }, memberCellChildren)),
              el("td", null, rolesWrap),
              el("td", null, renderStatusInline(m.is_banned ? "danger" : "positive", m.is_banned ? "Banned" : "Active")),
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
                showToast("Updated roles for " + memberLabel, "positive");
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
                    el("div", { className: "toggle-title", text: "Edit Roles for " + memberLabel }),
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
                  (targetBanned ? "Banned " : "Unbanned ") + memberLabel,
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
                      text: (targetBanned ? "Ban Member " : "Restore Member ") + memberLabel,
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
                  el("th", { text: "Member" }),
                  el("th", { text: "Roles" }),
                  el("th", { text: "Status" }),
                  el("th", { text: "Joined" }),
                  el("th", { text: "Actions" }),
                ]),
              ),
              tbody,
            ]),
          ),
        );
      }

      wrap.appendChild(rosterCard);
      return wrap;
    }

    function renderUsersTab(perms) {
      return renderMembersTab(perms);
    }

    function renderAdminsTab(perms) {
      const wrap = el("div", { className: "stack-lg" });
      const card = el("section", { className: "card card-flush" });
      const manageAllBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
        iconEl("people", "icon-sm"),
        "All Users",
      ]);
      manageAllBtn.addEventListener("click", function () {
        switchTab("users");
      });

      card.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h2", { className: "card-title" }, [iconEl("shield"), "Community Admins & Stewards"]),
            el("p", {
              className: "card-subtitle",
              text: "Owners, Board Admins, Moderators, and Educators with dashboard access.",
            }),
          ]),
          manageAllBtn,
        ]),
      );

      const adminMembers = state.members.filter(function (m) {
        const roles = Array.isArray(m.roles) ? m.roles.map(normalizeRoleId) : [];
        return roles.some(function (r) {
          return r === "owner" || r === "board_admin" || r === "moderator" || r === "educator";
        });
      });

      if (adminMembers.length === 0) {
        card.appendChild(
          el("div", { className: "empty-state" }, [
            iconEl("shield", "icon-xl"),
            el("p", { text: state.membersLoaded ? "No admin accounts listed yet." : "Loading admins\u2026" }),
          ]),
        );
      } else {
        const list = el("div", { className: "desk-list" });
        for (let i = 0; i < adminMembers.length; i += 1) {
          const m = adminMembers[i];
          const normRoles = Array.isArray(m.roles) ? m.roles.map(normalizeRoleId) : [];

          const editBtn = canEditMemberRoles(perms, m)
            ? el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
                iconEl("edit", "icon-sm"),
                "Edit Roles",
              ])
            : null;
          if (editBtn) {
            editBtn.addEventListener("click", function () {
              state.editingRolesPubkey = m.pubkey;
              state.editingRolesDraft = new Set(normRoles);
              state.banningPubkey = null;
              switchTab("users");
            });
          }

          list.appendChild(
            el("div", { className: "desk-row" }, [
              el("div", { className: "desk-row-left" }, [
                renderIdentityLockup({
                  pubkey: m.pubkey,
                  displayName: m.display_name,
                  handle: m.primary_handle,
                  nip05: m.nip05,
                  avatarSha256: m.avatar_sha256,
                  size: "md",
                }),
                renderRoleTagGroup(normRoles, 2),
              ]),
              editBtn,
            ]),
          );
        }
        card.appendChild(list);
      }

      wrap.appendChild(card);
      return wrap;
    }

    function renderInvitesTab(perms) {
      const wrap = el("div", { className: "stack-lg" });
      if (perms.canViewInvites) {
        const inviteCard = el("section", { className: "card" });
        inviteCard.appendChild(
          el("div", { className: "card-header" }, [
            el("div", null, [
              el("h2", { className: "card-title" }, [iconEl("person-plus"), "Community Invite Codes"]),
              el("p", {
                className: "card-subtitle",
                text: perms.canManageInvites
                  ? "Create temporary QR or text invite codes for new members, merchants, or educators."
                  : "Active community invite codes (read-only).",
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
              el("td", null, renderStatusInline(isRevoked ? "danger" : "positive", isRevoked ? "Revoked" : "Active")),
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
      refreshBtn.addEventListener("click", function () {
        loadAuditLog(false);
      });

      card.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h2", { className: "card-title" }, [iconEl("history"), "Steward Activity Log"]),
            el("p", {
              className: "card-subtitle",
              text: "Tamper-evident record of moderation and admin actions across this community.",
            }),
          ]),
          refreshBtn,
        ]),
      );

      if (state.auditEntries.length === 0) {
        card.appendChild(
          el("div", { className: "empty-state" }, [
            iconEl("history", "icon-xl"),
            el("p", { text: state.auditLoading ? "Loading activity log\u2026" : "No steward activity recorded yet." }),
          ]),
        );
        return card;
      }

      const tbody = el("tbody");
      for (let i = 0; i < state.auditEntries.length; i += 1) {
        const entry = state.auditEntries[i];
        tbody.appendChild(
          el("tr", null, [
            el("td", { className: "mono", text: "#" + String(entry.seq) }),
            el("td", { className: "field-hint", text: formatUnixTime(entry.timestamp_unix) }),
            el(
              "td",
              null,
              renderIdentityLockup({
                pubkey: entry.steward_pubkey,
                displayName: entry.steward_display_name,
                handle: entry.steward_handle,
                avatarSha256: entry.steward_avatar_sha256,
                size: "sm",
              }),
            ),
            el(
              "td",
              null,
              el("span", {
                className: "pill pill-neutral",
                title: String(entry.action || ""),
                text: formatAuditActionLabel(entry.action),
              }),
            ),
            el("td", { className: "mono", text: shortHex(entry.target_ref || "-", 12, 8) }),
            el("td", { text: String(entry.reason_code || "-") }),
            el("td", {
              className: "mono field-hint",
              title: "entry=" + String(entry.entry_hash || "") + " prev=" + String(entry.prev_hash || ""),
              text: shortHex(entry.entry_hash || "", 8, 6),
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
                el("th", { text: "When" }),
                el("th", { text: "Steward" }),
                el("th", { text: "Action" }),
                el("th", { text: "Target" }),
                el("th", { text: "Note / Method" }),
                el("th", { text: "Verification" }),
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
          showToast(kindLabel + " signed and published!", "positive");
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
        const kindLabel = req.kind === 30004 ? "Course" : "Lesson";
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

    function findCourseBySlug(slug) {
      for (let i = 0; i < state.classroomCourses.length; i += 1) {
        if (state.classroomCourses[i].d_slug === slug) return state.classroomCourses[i];
      }
      return null;
    }

    function getLessonsForCourse(course) {
      if (!course) return [];
      const byRef = new Map();
      const bySlug = new Map();
      for (let i = 0; i < state.classroomLessons.length; i += 1) {
        const l = state.classroomLessons[i];
        const ref = "30023:" + l.author_pubkey + ":" + l.d_slug;
        byRef.set(ref, l);
        bySlug.set(l.d_slug, l);
      }

      const ordered = [];
      const seen = new Set();
      const refs = Array.isArray(course.lesson_refs) ? course.lesson_refs : [];
      for (let i = 0; i < refs.length; i += 1) {
        const ref = refs[i];
        const slugPart = String(ref || "").split(":").slice(2).join(":");
        const match = byRef.get(ref) || bySlug.get(slugPart) || null;
        if (match && !seen.has(match.d_slug)) {
          seen.add(match.d_slug);
          ordered.push({ lesson: match, ref });
        }
      }
      for (let i = 0; i < state.classroomLessons.length; i += 1) {
        const l = state.classroomLessons[i];
        if (l.course_slug === course.d_slug && !seen.has(l.d_slug)) {
          seen.add(l.d_slug);
          ordered.push({ lesson: l, ref: "30023:" + l.author_pubkey + ":" + l.d_slug });
        }
      }
      return ordered;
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

    function cacheCoverPreviewDataUrl(sha256, dataUrl) {
      if (!HEX64_RE.test(sha256) || !isSafeImageDataUrl(dataUrl)) return;
      if (state.coverPreviewCache.size >= 64) {
        const oldestKey = state.coverPreviewCache.keys().next().value;
        if (oldestKey) state.coverPreviewCache.delete(oldestKey);
      }
      state.coverPreviewCache.set(sha256, dataUrl);
      state.coverPreviewFailed.delete(sha256);
    }

    function hydrateCourseCoverImg(imgNode, course) {
      if (!imgNode || !course) return;
      const sha = extractBlossomCoverSha256(course.cover_image_url);
      if (!sha) return;
      const cached = state.coverPreviewCache.get(sha);
      if (isSafeImageDataUrl(cached)) {
        imgNode.src = cached;
        return;
      }
      const epoch = state.coverSessionEpoch;
      ensureCoverDataUrl(sha).then(function (dataUrl) {
        if (!imgNode.isConnected || epoch !== state.coverSessionEpoch) return;
        if (isSafeImageDataUrl(dataUrl)) {
          imgNode.src = dataUrl;
        }
      });
    }

    async function uploadCustomCoverFileToBlossom(d, selectedFile) {
      const mime =
        typeof selectedFile.type === "string"
          ? selectedFile.type.split(";")[0].trim().toLowerCase()
          : "";
      if (!ALLOWED_COVER_MIMES.has(mime)) {
        d.coverError = "Cover image must be JPEG, PNG, or WebP.";
        showToast(d.coverError, "danger");
        render();
        return;
      }
      const sizeNum = Number(selectedFile.size);
      if (!Number.isFinite(sizeNum) || sizeNum <= 0 || sizeNum > MAX_COVER_BYTES) {
        d.coverError = "Cover image must be between 1 byte and 2 MB.";
        showToast(d.coverError, "danger");
        render();
        return;
      }

      const seq = (d.coverUploadSeq || 0) + 1;
      d.coverUploadSeq = seq;
      const epoch = state.coverSessionEpoch;
      const prevCoverUrl = d.coverImageUrl;
      const prevPreview = d.coverPreviewDataUrl;
      const prevPreset = d.selectedPresetSrc;
      const prevUploadedSuccess = d.coverUploadedSuccess;

      d.selectedPresetSrc = null;
      d.coverUploading = true;
      d.coverUploadedSuccess = false;
      d.coverError = null;
      render();

      let localDataUrl = null;
      try {
        localDataUrl = await readCoverFileAsSafeDataUrl(selectedFile);
      } catch (readErr) {
        if (state.courseDraft !== d || d.coverUploadSeq !== seq || epoch !== state.coverSessionEpoch) return;
        d.coverImageUrl = prevCoverUrl;
        d.coverPreviewDataUrl = prevPreview;
        d.selectedPresetSrc = prevPreset;
        d.coverUploadedSuccess = prevUploadedSuccess;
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
        const uploaded = await api.uploadClassroomCover(selectedFile);
        if (state.courseDraft !== d || d.coverUploadSeq !== seq || epoch !== state.coverSessionEpoch) return;
        d.coverImageUrl = uploaded.url;
        d.coverUploading = false;
        d.coverUploadedSuccess = true;
        d.coverError = null;
        cacheCoverPreviewDataUrl(uploaded.sha256, localDataUrl);
        showToast("Cover image uploaded", "positive");
      } catch (uploadErr) {
        if (state.courseDraft !== d || d.coverUploadSeq !== seq || epoch !== state.coverSessionEpoch) return;
        d.coverImageUrl = prevCoverUrl;
        d.coverPreviewDataUrl = prevPreview;
        d.selectedPresetSrc = prevPreset;
        d.coverUploadedSuccess = prevUploadedSuccess;
        d.coverUploading = false;
        d.coverError = uploadErr ? uploadErr.message : "Could not upload cover image.";
        showToast(d.coverError, "danger");
      } finally {
        if (state.courseDraft === d && d.coverUploadSeq === seq && epoch === state.coverSessionEpoch) {
          render();
        }
      }
    }

    async function uploadPresetCoverToBlossom(d, preset) {
      if (!preset || !SAFE_COVER_SRC_RE.test(String(preset.src || ""))) return;
      const seq = (d.coverUploadSeq || 0) + 1;
      d.coverUploadSeq = seq;
      const epoch = state.coverSessionEpoch;
      const prevCoverUrl = d.coverImageUrl;
      const prevPreview = d.coverPreviewDataUrl;
      const prevPreset = d.selectedPresetSrc;
      const prevUploadedSuccess = d.coverUploadedSuccess;

      d.selectedPresetSrc = preset.src;
      d.coverPreviewDataUrl = null;
      d.coverUploading = true;
      d.coverUploadedSuccess = false;
      d.coverError = null;
      render();

      try {
        const resp = await root.fetch(preset.src, {
          credentials: "same-origin",
          cache: "force-cache",
          referrerPolicy: "no-referrer",
        });
        if (!resp || !resp.ok) {
          throw new Error("Could not load preset cover artwork from admin bundle.");
        }
        const respCt =
          resp.headers && typeof resp.headers.get === "function"
            ? resp.headers.get("content-type")
            : null;
        const headerMime = respCt ? respCt.split(";")[0].trim().toLowerCase() : "";
        if (headerMime && !ALLOWED_COVER_MIMES.has(headerMime) && headerMime !== "application/octet-stream") {
          throw new Error("Preset cover returned unsupported Content-Type: " + headerMime);
        }
        const rawBlob = await resp.blob();
        const lowerSrc = preset.src.toLowerCase();
        const inferredMime = lowerSrc.endsWith(".png")
          ? "image/png"
          : lowerSrc.endsWith(".webp")
            ? "image/webp"
            : "image/jpeg";
        const blobMime =
          rawBlob && typeof rawBlob.type === "string"
            ? rawBlob.type.split(";")[0].trim().toLowerCase()
            : "";
        if (blobMime && !ALLOWED_COVER_MIMES.has(blobMime) && blobMime !== "application/octet-stream") {
          throw new Error("Preset cover blob has unsupported MIME type: " + blobMime);
        }
        const effectiveMime = ALLOWED_COVER_MIMES.has(blobMime)
          ? blobMime
          : ALLOWED_COVER_MIMES.has(headerMime)
            ? headerMime
            : inferredMime;
        const uploadBlob = ALLOWED_COVER_MIMES.has(blobMime)
          ? rawBlob
          : new Blob([rawBlob], { type: effectiveMime });

        const localDataUrl = await readCoverFileAsSafeDataUrl(uploadBlob);
        if (state.courseDraft !== d || d.coverUploadSeq !== seq || epoch !== state.coverSessionEpoch) return;
        d.coverPreviewDataUrl = localDataUrl;
        render();

        const uploaded = await api.uploadClassroomCover(uploadBlob);
        if (state.courseDraft !== d || d.coverUploadSeq !== seq || epoch !== state.coverSessionEpoch) return;
        d.coverImageUrl = uploaded.url;
        d.coverUploading = false;
        d.coverUploadedSuccess = true;
        d.coverError = null;
        cacheCoverPreviewDataUrl(uploaded.sha256, localDataUrl);
        showToast("Cover image uploaded", "positive");
      } catch (err) {
        if (state.courseDraft !== d || d.coverUploadSeq !== seq || epoch !== state.coverSessionEpoch) return;
        d.coverImageUrl = prevCoverUrl;
        d.coverPreviewDataUrl = prevPreview;
        d.selectedPresetSrc = prevPreset;
        d.coverUploadedSuccess = prevUploadedSuccess;
        d.coverUploading = false;
        d.coverError = err ? err.message : "Could not upload preset cover image.";
        showToast(d.coverError, "danger");
      } finally {
        if (state.courseDraft === d && d.coverUploadSeq === seq && epoch === state.coverSessionEpoch) {
          render();
        }
      }
    }

    function startCourseWizard(course) {
      if (course) {
        const parsedCover = parseBlossomCoverUrl(course.cover_image_url);
        const cachedPreview =
          parsedCover && state.coverPreviewCache.has(parsedCover.sha256)
            ? state.coverPreviewCache.get(parsedCover.sha256)
            : null;
        const overrideSrc =
          course.d_slug &&
          state.courseCoverOverrides &&
          typeof state.courseCoverOverrides[course.d_slug] === "string" &&
          SAFE_COVER_SRC_RE.test(state.courseCoverOverrides[course.d_slug])
            ? state.courseCoverOverrides[course.d_slug]
            : null;
        state.courseDraft = {
          editingSlug: course.d_slug,
          title: course.title,
          slug: course.d_slug,
          slugTouched: true,
          description: course.description,
          coverImageUrl: parsedCover ? parsedCover.url : null,
          coverPreviewDataUrl: cachedPreview,
          selectedPresetSrc: !parsedCover ? overrideSrc : null,
          coverUploading: false,
          coverUploadedSuccess: false,
          coverError: null,
          coverUploadSeq: 0,
          allowedRoles: new Set(course.allowed_roles.length > 0 ? course.allowed_roles : ["neighbor"]),
          lessonRefs: course.lesson_refs.slice(),
        };
      } else {
        state.courseDraft = makeBlankCourseDraft();
      }
      state.wizardStep = 1;
      state.classroomView = "wizard";
      state.classroomSubTab = "courses";
    }

    function loadLessonIntoStudio(lesson, courseSlug) {
      if (!lesson) {
        const blank = makeBlankLessonDraft();
        blank.courseSlug = courseSlug || "";
        state.lessonDraft = blank;
        state.lessonBlocks = [
          createNotionBlock("heading2", { text: "" }),
          createNotionBlock("paragraph", { text: "" }),
        ];
        state.lessonEditorMode = "blocks";
        state.blockPaletteOpen = false;
        return;
      }

      let attachQuiz = false;
      let passThresholdPct = 80;
      let questions = [makeBlankQuizQuestion(1)];
      if (lesson.quiz_json) {
        try {
          const parsed = JSON.parse(lesson.quiz_json);
          if (parsed && Array.isArray(parsed.questions) && parsed.questions.length > 0) {
            attachQuiz = true;
            passThresholdPct = Number(parsed.pass_threshold_pct) || 80;
            questions = parsed.questions.map(function (q, idx) {
              return {
                id: String(q.id || "q" + String(idx + 1)),
                prompt_plain_text: String(q.prompt_plain_text || ""),
                choices: Array.isArray(q.choices)
                  ? q.choices.map(function (c, cIdx) {
                      return {
                        id: String(c.id || String.fromCharCode(97 + cIdx)),
                        text_plain_text: String(c.text_plain_text || ""),
                      };
                    })
                  : [
                      { id: "a", text_plain_text: "" },
                      { id: "b", text_plain_text: "" },
                    ],
                correct_choice_id: String(q.correct_choice_id || "a"),
                explanation_plain_text: String(q.explanation_plain_text || ""),
              };
            });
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
        courseSlug: lesson.course_slug || courseSlug || "",
        duration: lesson.duration || "5 min",
        format: lesson.format || "Reading",
        content: lesson.content,
        attachQuiz,
        passThresholdPct,
        questions,
      };
      state.lessonBlocks = markdownToNotionBlocks(lesson.content);
      state.lessonEditorMode = "blocks";
      state.blockPaletteOpen = false;
    }

    function openCourseStudio(courseSlug) {
      const course = findCourseBySlug(courseSlug);
      if (!course) {
        state.classroomView = "gallery";
        render();
        return;
      }
      state.activeCourseSlug = course.d_slug;
      state.classroomView = "studio";
      state.classroomSubTab = "courses";
      state.studioOrderDirty = false;
      const items = getLessonsForCourse(course);
      if (items.length > 0) {
        loadLessonIntoStudio(items[0].lesson, course.d_slug);
      } else {
        loadLessonIntoStudio(null, course.d_slug);
      }
      render();
    }

    function syncLessonBlocksToDraft() {
      state.lessonDraft.content = notionBlocksToMarkdown(state.lessonBlocks);
    }

    function renderClassroomGallery(perms) {
      const wrap = el("div", { className: "stack-lg" });

      const headerActions = [];
      if (state.pendingSignRequests.length > 0) {
        const queueBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
          iconEl("phone", "icon-sm"),
          "Phone Queue (" + String(state.pendingSignRequests.length) + ")",
        ]);
        queueBtn.addEventListener("click", function () {
          state.classroomView = "pending";
          state.classroomSubTab = "pending";
          render();
        });
        headerActions.push(queueBtn);
      }

      if (perms.canWriteClassroom) {
        const newCourseBtn = el("button", { type: "button", className: "btn btn-primary" }, [
          iconEl("plus", "icon-sm"),
          "New Course",
        ]);
        newCourseBtn.addEventListener("click", function () {
          startCourseWizard(null);
          render();
        });
        headerActions.push(newCourseBtn);
      }

      wrap.appendChild(
        el("div", { className: "gallery-header" }, [
          el("div", { className: "gallery-title-block" }, [
            el("h3", { className: "gallery-title", text: "Courses" }),
            el("span", {
              className: "field-hint",
              text:
                String(state.classroomCourses.length) +
                " course" +
                (state.classroomCourses.length === 1 ? "" : "s"),
            }),
          ]),
          el("div", { className: "btn-row" }, headerActions),
        ]),
      );

      if (state.classroomCourses.length === 0) {
        const emptyCta = perms.canWriteClassroom
          ? el("button", { type: "button", className: "btn btn-primary" }, [
              iconEl("plus", "icon-sm"),
              "Create Your First Course",
            ])
          : null;
        if (emptyCta) {
          emptyCta.addEventListener("click", function () {
            startCourseWizard(null);
            render();
          });
        }
        wrap.appendChild(
          el("section", { className: "card empty-state" }, [
            iconEl("graduation-cap", "icon-xl"),
            el("p", { text: "No courses yet. Start a guided course with cover artwork and visual lessons." }),
            emptyCta,
          ]),
        );
        return wrap;
      }

      const grid = el("div", { className: "course-gallery-grid" });
      for (let i = 0; i < state.classroomCourses.length; i += 1) {
        const c = state.classroomCourses[i];
        const coverSrc = resolveCourseCover(c, state.courseCoverOverrides);
        const allowsTourist = Array.isArray(c.allowed_roles) && c.allowed_roles.includes("tourist");
        const courseLessons = getLessonsForCourse(c);

        const openCourse = function () {
          openCourseStudio(c.d_slug);
        };

        const coverImg = createSafeImageEl(coverSrc, c.title, "course-cover-img");
        hydrateCourseCoverImg(coverImg, c);
        const media = el(
          "button",
          {
            type: "button",
            className: "course-cover-media-btn",
            "aria-label": "Open " + c.title,
          },
          [
            coverImg,
            el(
              "span",
              {
                className: allowsTourist
                  ? "course-cover-badge course-cover-badge-gold"
                  : "course-cover-badge",
              },
              [
                iconEl(allowsTourist ? "tourist" : "people", "icon-sm"),
                allowsTourist ? "Visitors Welcome" : "Members",
              ],
            ),
          ],
        );
        media.addEventListener("click", openCourse);

        const titleBtn = el("button", {
          type: "button",
          className: "course-cover-title-btn",
          text: c.title,
        });
        titleBtn.addEventListener("click", openCourse);
        const titleEl = el("h4", { className: "course-cover-title" }, titleBtn);

        const footActions = [];
        if (perms.canWriteClassroom) {
          const settingsBtn = el(
            "button",
            {
              type: "button",
              className: "btn btn-ghost btn-sm",
              title: "Edit course settings",
              "aria-label": "Edit settings for " + c.title,
            },
            iconEl("gear", "icon-sm"),
          );
          settingsBtn.addEventListener("click", function (evt) {
            evt.stopPropagation();
            startCourseWizard(c);
            render();
          });
          footActions.push(settingsBtn);
        }

        const openBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
          "Open",
          iconEl("arrow-right", "icon-sm"),
        ]);
        openBtn.addEventListener("click", openCourse);
        footActions.push(openBtn);

        const card = el("article", { className: "course-cover-card" }, [
          media,
          el("div", { className: "course-cover-body" }, [
            titleEl,
            el("p", {
              className: "course-cover-desc",
              text: c.description || "Open this course to write and organize visual lessons.",
            }),
            el("div", { className: "course-cover-foot" }, [
              el("span", { className: "course-cover-count" }, [
                iconEl("book", "icon-sm"),
                String(courseLessons.length) + " lesson" + (courseLessons.length === 1 ? "" : "s"),
              ]),
              el("div", { className: "btn-row" }, footActions),
            ]),
          ]),
        ]);
        grid.appendChild(card);
      }

      wrap.appendChild(grid);
      return wrap;
    }

    function renderCourseWizard(perms) {
      const d = state.courseDraft;
      const step = state.wizardStep;
      const isDirectNip07 = canDirectNip07ClassroomSign();
      const shell = el("div", { className: "wizard-shell" });

      // Top back row
      const backBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, [
        iconEl("arrow-left", "icon-sm"),
        "Back to Courses",
      ]);
      backBtn.addEventListener("click", function () {
        state.classroomView = "gallery";
        render();
      });

      shell.appendChild(
        el("div", { className: "gallery-header" }, [
          backBtn,
          el("span", {
            className: "pill pill-neutral",
            text: d.editingSlug ? "Edit Course" : "New Course Guide",
          }),
        ]),
      );

      // 3-Step Visual Stepper
      const stepsMeta = [
        { num: 1, title: "Basics & Cover", sub: "Title, summary & image" },
        { num: 2, title: "Audience", sub: "Who can view it" },
        { num: 3, title: "Lessons & Publish", sub: "Order & sign" },
      ];
      const stepper = el("div", { className: "wizard-stepper" });
      for (let i = 0; i < stepsMeta.length; i += 1) {
        const sm = stepsMeta[i];
        const isDone = sm.num < step;
        const isActive = sm.num === step;
        const btn = el(
          "button",
          {
            type: "button",
            className:
              "wizard-step-pill" +
              (isActive ? " is-active" : "") +
              (isDone ? " is-done" : ""),
          },
          [
            el("span", { className: "wizard-step-num", text: isDone ? "\u2713" : String(sm.num) }),
            el("div", { className: "wizard-step-text" }, [
              el("span", { className: "wizard-step-title", text: sm.title }),
              el("span", { className: "wizard-step-sub", text: sm.sub }),
            ]),
          ],
        );
        btn.addEventListener("click", function () {
          if (sm.num < step) {
            state.wizardStep = sm.num;
            render();
          }
        });
        stepper.appendChild(btn);
      }
      shell.appendChild(stepper);

      const card = el("section", { className: "card form-stack" });

      if (step === 1) {
        card.appendChild(
          el("div", null, [
            el("h3", { className: "card-title", text: "1. Name your course & pick a cover" }),
            el("p", {
              className: "card-subtitle",
              text: "Learners browse courses visually by their cover picture and short description.",
            }),
          ]),
        );

        const titleInput = el("input", {
          id: "course-title-input",
          className: "input",
          type: "text",
          maxlength: "128",
          required: true,
          placeholder: "e.g. Community Walking Tour",
          value: d.title,
        });
        const slugInput = el("input", {
          id: "course-slug-input",
          className: "input input-mono",
          type: "text",
          maxlength: "128",
          readonly: Boolean(d.editingSlug),
          placeholder: "e.g. community-walking-tour",
          value: d.slug,
        });
        titleInput.addEventListener("input", function () {
          d.title = titleInput.value;
          if (!d.editingSlug && !d.slugTouched) {
            d.slug = slugifyClassroomId(d.title);
            slugInput.value = d.slug;
          }
        });
        slugInput.addEventListener("input", function () {
          d.slugTouched = true;
          d.slug = slugInput.value.trim().toLowerCase();
        });

        const descInput = el("textarea", {
          id: "course-desc-input",
          className: "textarea",
          rows: "3",
          placeholder: "Write 1\u20132 friendly sentences explaining what members will learn.",
        });
        descInput.value = d.description;
        descInput.addEventListener("input", function () {
          d.description = descInput.value;
        });

        card.appendChild(
          el("div", { className: "field" }, [
            el("label", { for: "course-title-input", text: "Course Title" }),
            titleInput,
          ]),
        );
        card.appendChild(
          el("div", { className: "field" }, [
            el("label", { for: "course-desc-input", text: "Short Description" }),
            descInput,
          ]),
        );

        // Unified Course Cover Picker: 4 Kijiji Artwork Presets + Styled Custom Upload
        const coverBox = el("div", { className: "course-cover-box" });
        const coverUploadDisabled = !perms.canWriteClassroom || d.coverUploading;
        const customCoverInput = el("input", {
          id: "course-cover-input",
          className: "sr-only",
          type: "file",
          accept: "image/jpeg,image/png,image/webp",
          disabled: coverUploadDisabled,
        });
        customCoverInput.addEventListener("change", function () {
          const file = customCoverInput.files && customCoverInput.files[0];
          if (!file) return;
          uploadCustomCoverFileToBlossom(d, file);
        });
        const uploadTriggerLabel = el(
          "label",
          {
            for: "course-cover-input",
            className: coverUploadDisabled
              ? "btn btn-secondary btn-sm file-upload-trigger is-disabled"
              : "btn btn-secondary btn-sm file-upload-trigger",
          },
          [
            iconEl("upload", "icon-sm"),
            d.coverUploading
              ? "Uploading\u2026"
              : d.coverImageUrl
                ? "Replace Cover Image"
                : "Upload Cover Image",
          ],
        );

        const coverStatusPills = [];
        if (d.coverUploading) {
          coverStatusPills.push(renderStatusInline("caution", "Uploading cover\u2026"));
        } else if (d.coverUploadedSuccess && d.coverImageUrl) {
          coverStatusPills.push(renderStatusInline("positive", "Cover image saved"));
        } else if (d.coverImageUrl) {
          coverStatusPills.push(renderStatusInline("positive", "Cover image attached"));
        }

        const coverBtnRow = [
          el("div", { className: "file-upload-wrap" }, [customCoverInput, uploadTriggerLabel]),
        ];
        if ((d.coverImageUrl || d.coverPreviewDataUrl || d.selectedPresetSrc) && perms.canWriteClassroom) {
          const removeCoverBtn = el("button", { type: "button", className: "btn btn-danger btn-sm" }, [
            iconEl("trash", "icon-sm icon-danger"),
            "Remove Cover",
          ]);
          removeCoverBtn.addEventListener("click", function () {
            const targetSlug = String(d.editingSlug || d.slug || "").trim().toLowerCase();
            if (targetSlug && state.courseCoverOverrides[targetSlug]) {
              delete state.courseCoverOverrides[targetSlug];
            }
            d.coverUploadSeq = (d.coverUploadSeq || 0) + 1;
            d.coverImageUrl = null;
            d.coverPreviewDataUrl = null;
            d.selectedPresetSrc = null;
            d.coverUploading = false;
            d.coverUploadedSuccess = false;
            d.coverError = null;
            render();
          });
          coverBtnRow.push(removeCoverBtn);
        }
        const coverControlChildren = [el("div", { className: "btn-row" }, coverBtnRow)];
        if (coverStatusPills.length > 0) {
          coverControlChildren.push(el("div", { className: "merchant-meta" }, coverStatusPills));
        }
        if (d.coverError) {
          coverControlChildren.push(
            el("div", { className: "banner banner-danger", role: "alert" }, [
              iconEl("warning", "icon-sm icon-danger"),
              el("span", { text: d.coverError }),
            ]),
          );
        }

        const coverPreviewRowChildren = [];
        if (d.coverPreviewDataUrl || d.selectedPresetSrc || d.coverImageUrl) {
          const previewFrame = el("div", { className: "course-cover-preview-frame" });
          if (isSafeImageDataUrl(d.coverPreviewDataUrl)) {
            previewFrame.appendChild(
              createSafeImageEl(d.coverPreviewDataUrl, "Course cover preview", "course-cover-preview-img"),
            );
          } else if (d.selectedPresetSrc && SAFE_COVER_SRC_RE.test(d.selectedPresetSrc)) {
            previewFrame.appendChild(
              createSafeImageEl(d.selectedPresetSrc, "Course cover preview", "course-cover-preview-img"),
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
                if (isSafeImageDataUrl(dataUrl)) {
                  d.coverPreviewDataUrl = dataUrl;
                  previewFrame.replaceChildren(
                    createSafeImageEl(dataUrl, "Course cover preview", "course-cover-preview-img"),
                  );
                } else {
                  previewFrame.replaceChildren(
                    el("span", { className: "course-cover-placeholder", text: "Preview unavailable" }),
                  );
                }
              });
            }
          }
          coverPreviewRowChildren.push(previewFrame);
        }
        coverPreviewRowChildren.push(el("div", { className: "course-cover-controls" }, coverControlChildren));
        coverBox.appendChild(el("div", { className: "course-cover-preview-wrap" }, coverPreviewRowChildren));

        const coverGrid = el("div", { className: "cover-picker-grid" });
        for (let i = 0; i < COURSE_COVER_PRESETS.length; i += 1) {
          const preset = COURSE_COVER_PRESETS[i];
          const selected = d.selectedPresetSrc === preset.src;
          const presetBtn = el(
            "button",
            {
              type: "button",
              className: selected ? "cover-preset-btn is-selected" : "cover-preset-btn",
              disabled: !perms.canWriteClassroom || d.coverUploading,
            },
            [
              createSafeImageEl(preset.src, preset.label, "cover-preset-img"),
              el("span", { className: "cover-preset-label", text: preset.label }),
            ],
          );
          presetBtn.addEventListener("click", function () {
            if (!perms.canWriteClassroom || d.coverUploading) return;
            uploadPresetCoverToBlossom(d, preset);
          });
          coverGrid.appendChild(presetBtn);
        }

        card.appendChild(
          el("div", { className: "field" }, [
            el("label", { for: "course-cover-input", text: "Course Cover Image" }),
            coverBox,
            el("div", {
              className: "field-hint",
              text: "JPEG, PNG, or WebP up to 2 MB \u00B7 EXIF metadata stripped automatically",
            }),
            el("div", {
              className: "field-hint",
              text: "Or pick a Kijiji artwork preset below:",
            }),
            coverGrid,
          ]),
        );

        // Collapsible Advanced URL Slug
        const adv = el("details", { className: "wizard-advanced" }, [
          el("summary", { text: "Advanced: Course ID (" + (d.slug || "auto") + ")" }),
          el("div", { className: "wizard-advanced-body field" }, [
            el("label", { for: "course-slug-input", text: "URL-safe identifier" }),
            slugInput,
          ]),
        ]);
        card.appendChild(adv);

        const nextBtn = el(
          "button",
          {
            type: "button",
            className: "btn btn-primary",
            disabled: d.coverUploading,
          },
          [
            d.coverUploading ? "Uploading cover\u2026" : "Next: Audience",
            iconEl("arrow-right", "icon-sm"),
          ],
        );
        nextBtn.addEventListener("click", function () {
          const t = String(d.title || "").trim();
          if (!t) {
            showToast("Please enter a course title first", "danger");
            return;
          }
          if (!d.slug) {
            d.slug = slugifyClassroomId(t);
          }
          const tCheck = detectRawHtmlOrScript(t);
          const dCheck = detectRawHtmlOrScript(d.description);
          if (!tCheck.ok || !dCheck.ok) {
            showToast((!tCheck.ok ? tCheck.reason : dCheck.reason) || "Plain text only", "danger");
            return;
          }
          state.wizardStep = 2;
          render();
        });

        card.appendChild(
          el("div", { className: "wizard-footer" }, [
            el("span", { className: "field-hint", text: "Step 1 of 3" }),
            nextBtn,
          ]),
        );
      } else if (step === 2) {
        card.appendChild(
          el("div", null, [
            el("h3", { className: "card-title", text: "2. Choose who can see this course" }),
            el("p", {
              className: "card-subtitle",
              text: "Pick a quick audience preset or adjust individual member roles below.",
            }),
          ]),
        );

        const presetRow = el("div", { className: "pill-group" });
        const audiencePresets = [
          {
            label: "Everyone (incl. Visitors)",
            roles: ["tourist", "probation_member", "neighbor", "program_member", "verified_merchant", "educator", "owner"],
          },
          {
            label: "Community Members",
            roles: ["neighbor", "program_member", "verified_merchant", "educator", "owner"],
          },
          {
            label: "Merchants Only",
            roles: ["verified_merchant", "educator", "owner"],
          },
        ];
        for (let i = 0; i < audiencePresets.length; i += 1) {
          const ap = audiencePresets[i];
          const pBtn = el("button", { type: "button", className: "filter-pill", text: ap.label });
          pBtn.addEventListener("click", function () {
            d.allowedRoles = new Set(ap.roles);
            render();
          });
          presetRow.appendChild(pBtn);
        }
        card.appendChild(presetRow);

        const touristDef = CLASSROOM_ROLES[0];
        const touristCb = el("input", {
          type: "checkbox",
          checked: d.allowedRoles.has(touristDef.id),
        });
        touristCb.addEventListener("change", function () {
          if (touristCb.checked) d.allowedRoles.add(touristDef.id);
          else d.allowedRoles.delete(touristDef.id);
        });
        card.appendChild(
          el("label", { className: "role-check-tourist" }, [
            touristCb,
            iconEl("tourist", "icon-sm"),
            el("span", { text: "Visitors Welcome \u2014 open to visiting tourists" }),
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
            if (cb.checked) d.allowedRoles.add(rd.id);
            else d.allowedRoles.delete(rd.id);
          });
          otherRolesGrid.appendChild(el("label", { className: "role-check-item" }, [cb, rd.label]));
        }
        card.appendChild(otherRolesGrid);

        const prevBtn = el("button", { type: "button", className: "btn btn-ghost" }, [
          iconEl("arrow-left", "icon-sm"),
          "Back",
        ]);
        prevBtn.addEventListener("click", function () {
          state.wizardStep = 1;
          render();
        });

        const nextBtn = el("button", { type: "button", className: "btn btn-primary" }, [
          "Next: Lessons & Publish",
          iconEl("arrow-right", "icon-sm"),
        ]);
        nextBtn.addEventListener("click", function () {
          if (d.allowedRoles.size === 0) {
            showToast("Select at least one role for this course", "danger");
            return;
          }
          state.wizardStep = 3;
          render();
        });

        card.appendChild(el("div", { className: "wizard-footer" }, [prevBtn, nextBtn]));
      } else {
        card.appendChild(
          el("div", null, [
            el("h3", { className: "card-title", text: "3. Attach lessons & publish" }),
            el("p", {
              className: "card-subtitle",
              text: "Include existing lessons now, or publish right away and write new lessons inside the Course Studio.",
            }),
          ]),
        );

        // Summary preview card
        const roleCount = d.allowedRoles.size;
        const openToVisitors = d.allowedRoles.has("tourist");
        const summaryFallbackSrc = isSafeImageDataUrl(d.coverPreviewDataUrl)
          ? d.coverPreviewDataUrl
          : d.selectedPresetSrc && SAFE_COVER_SRC_RE.test(d.selectedPresetSrc)
            ? d.selectedPresetSrc
            : resolveCourseCover({ d_slug: d.slug, title: d.title }, state.courseCoverOverrides);
        const summaryThumb = createSafeImageEl(
          summaryFallbackSrc,
          d.title || "Course cover",
          "wizard-summary-thumb",
        );
        if (!isSafeImageDataUrl(d.coverPreviewDataUrl) && d.coverImageUrl) {
          hydrateCourseCoverImg(summaryThumb, { cover_image_url: d.coverImageUrl });
        }
        card.appendChild(
          el("div", { className: "wizard-summary" }, [
            summaryThumb,
            el("div", null, [
              el("div", { className: "toggle-title", text: d.title || "Untitled Course" }),
              el("div", {
                className: "field-hint",
                text:
                  (openToVisitors ? "Visitors Welcome \u00B7 " : "") +
                  String(roleCount) +
                  " role(s) \u00B7 " +
                  String(d.lessonRefs.length) +
                  " lesson(s) attached",
              }),
            ]),
          ]),
        );

        if (state.classroomLessons.length > 0) {
          const lessonByRef = new Map();
          const allRefs = [];
          for (let i = 0; i < state.classroomLessons.length; i += 1) {
            const l = state.classroomLessons[i];
            if (!HEX64_RE.test(l.author_pubkey) || !isValidClassroomSlug(l.d_slug)) continue;
            const ref = "30023:" + l.author_pubkey + ":" + l.d_slug;
            lessonByRef.set(ref, l);
            allRefs.push(ref);
          }

          const orderedDisplayRefs = d.lessonRefs.slice();
          const selectedSet = new Set(d.lessonRefs);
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
                d.lessonRefs = d.lessonRefs.filter(function (r) {
                  return r !== ref;
                });
              }
              render();
            });

            const left = el("label", { className: "lesson-picker-left" }, [
              cb,
              isSelected ? el("span", { className: "lesson-order-badge", text: String(selIdx + 1) }) : null,
              el("div", null, [
                el("div", { className: "toggle-title", text: lessonObj ? lessonObj.title : ref }),
                el("div", {
                  className: "field-hint",
                  text: lessonObj ? (lessonObj.duration || "Reading") : ref,
                }),
              ]),
            ]);

            const rowChildren = [left];
            if (isSelected) {
              const upBtn = el(
                "button",
                { type: "button", className: "btn btn-ghost btn-sm", disabled: selIdx === 0, "aria-label": "Move up" },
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
                  "aria-label": "Move down",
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
          card.appendChild(pickerList);
        }

        const prevBtn = el("button", { type: "button", className: "btn btn-ghost" }, [
          iconEl("arrow-left", "icon-sm"),
          "Back",
        ]);
        prevBtn.addEventListener("click", function () {
          state.wizardStep = 2;
          render();
        });

        const publishBtn = el(
          "button",
          {
            type: "button",
            className: isDirectNip07 ? "btn btn-primary" : "btn btn-espresso",
            disabled: !perms.canWriteClassroom || state.classroomPublishing || d.coverUploading,
          },
          [
            iconEl(isDirectNip07 ? "key" : "send", isDirectNip07 ? "icon-sm" : "icon-sm icon-on-dark"),
            state.classroomPublishing
              ? "Publishing\u2026"
              : d.coverUploading
                ? "Uploading cover\u2026"
                : isDirectNip07
                  ? "Sign & Publish Course"
                  : "Send to Kijiji Phone to Sign",
          ],
        );
        publishBtn.addEventListener("click", async function () {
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
            showToast(err ? err.message : "Check course details", "danger");
            return;
          }
          if (built.d_slug) {
            if (d.coverImageUrl && d.selectedPresetSrc && SAFE_COVER_SRC_RE.test(d.selectedPresetSrc)) {
              state.courseCoverOverrides[built.d_slug] = d.selectedPresetSrc;
            } else {
              delete state.courseCoverOverrides[built.d_slug];
            }
          }
          const ok = await publishOrQueueClassroomDraft(built, "Course");
          if (ok) {
            state.classroomView = "gallery";
            render();
          }
        });

        card.appendChild(el("div", { className: "wizard-footer" }, [prevBtn, publishBtn]));
      }

      shell.appendChild(card);
      return shell;
    }

    function renderNotionBlockItem(blk, idx, total) {
      const box = el("div", { className: "notion-block" });

      const typeSel = el("select", { className: "notion-type-select", "aria-label": "Block type" });
      for (let i = 0; i < NOTION_BLOCK_TYPES.length; i += 1) {
        const bt = NOTION_BLOCK_TYPES[i];
        typeSel.appendChild(el("option", { value: bt.type, selected: blk.type === bt.type, text: bt.label }));
      }
      typeSel.addEventListener("change", function () {
        const nextType = typeSel.value;
        const textVal =
          blk.type === "checklist"
            ? (blk.items || []).map(function (it) { return it.text; }).filter(Boolean).join("\n")
            : String(blk.text || "");
        const nextBlock =
          nextType === "checklist"
            ? createNotionBlock("checklist", {
                id: blk.id,
                items: textVal
                  ? textVal.split("\n").map(function (line) { return { checked: false, text: line }; })
                  : [{ checked: false, text: "" }],
              })
            : createNotionBlock(nextType, { id: blk.id, text: textVal, tone: blk.tone });
        state.lessonBlocks[idx] = nextBlock;
        syncLessonBlocksToDraft();
        render();
      });

      const upBtn = el(
        "button",
        { type: "button", className: "notion-icon-btn", disabled: idx === 0, title: "Move block up", "aria-label": "Move block up" },
        iconEl("arrow-up", "icon-sm"),
      );
      upBtn.addEventListener("click", function () {
        if (idx <= 0) return;
        const tmp = state.lessonBlocks[idx - 1];
        state.lessonBlocks[idx - 1] = state.lessonBlocks[idx];
        state.lessonBlocks[idx] = tmp;
        syncLessonBlocksToDraft();
        render();
      });

      const downBtn = el(
        "button",
        {
          type: "button",
          className: "notion-icon-btn",
          disabled: idx >= total - 1,
          title: "Move block down",
          "aria-label": "Move block down",
        },
        iconEl("arrow-down", "icon-sm"),
      );
      downBtn.addEventListener("click", function () {
        if (idx >= total - 1) return;
        const tmp = state.lessonBlocks[idx + 1];
        state.lessonBlocks[idx + 1] = state.lessonBlocks[idx];
        state.lessonBlocks[idx] = tmp;
        syncLessonBlocksToDraft();
        render();
      });

      const delBtn = el(
        "button",
        { type: "button", className: "notion-icon-btn", title: "Remove block", "aria-label": "Remove block" },
        iconEl("trash", "icon-sm icon-danger"),
      );
      delBtn.addEventListener("click", function () {
        state.lessonBlocks.splice(idx, 1);
        if (state.lessonBlocks.length === 0) {
          state.lessonBlocks.push(createNotionBlock("paragraph", { text: "" }));
        }
        syncLessonBlocksToDraft();
        render();
      });

      const toolbarLeft = [typeSel];
      if (blk.type === "callout") {
        const toneSel = el("select", { className: "notion-type-select", "aria-label": "Callout tone" }, [
          el("option", { value: "tip", selected: blk.tone === "tip", text: "Tip" }),
          el("option", { value: "note", selected: blk.tone === "note", text: "Note" }),
          el("option", { value: "warning", selected: blk.tone === "warning", text: "Warning" }),
        ]);
        toneSel.addEventListener("change", function () {
          blk.tone = toneSel.value;
          syncLessonBlocksToDraft();
          render();
        });
        toolbarLeft.push(toneSel);
      }

      box.appendChild(
        el("div", { className: "notion-block-toolbar" }, [
          el("div", { className: "notion-block-actions" }, toolbarLeft),
          el("div", { className: "notion-block-actions" }, [upBtn, downBtn, delBtn]),
        ]),
      );

      if (blk.type === "divider") {
        box.appendChild(el("hr", { className: "notion-divider-line" }));
        return box;
      }

      if (blk.type === "heading1" || blk.type === "heading2" || blk.type === "heading3") {
        const cls =
          blk.type === "heading1"
            ? "notion-field notion-field-h1"
            : blk.type === "heading2"
              ? "notion-field notion-field-h2"
              : "notion-field notion-field-h3";
        const inp = el("input", {
          type: "text",
          className: cls,
          placeholder: blk.type === "heading1" ? "Heading 1" : blk.type === "heading2" ? "Heading 2" : "Heading 3",
          value: blk.text || "",
        });
        inp.addEventListener("input", function () {
          blk.text = inp.value;
          syncLessonBlocksToDraft();
        });
        box.appendChild(inp);
        return box;
      }

      if (blk.type === "checklist") {
        const rowsWrap = el("div", { className: "notion-checklist-rows" });
        const items = Array.isArray(blk.items) ? blk.items : [];
        for (let cIdx = 0; cIdx < items.length; cIdx += 1) {
          const item = items[cIdx];
          const cb = el("input", { type: "checkbox", checked: Boolean(item.checked) });
          cb.addEventListener("change", function () {
            item.checked = cb.checked;
            syncLessonBlocksToDraft();
          });
          const itemIn = el("input", {
            type: "text",
            className: "notion-field notion-field-p",
            placeholder: "Checklist item\u2026",
            value: item.text || "",
          });
          itemIn.addEventListener("input", function () {
            item.text = itemIn.value;
            syncLessonBlocksToDraft();
          });
          const rmBtn =
            items.length > 1
              ? el("button", { type: "button", className: "notion-icon-btn", "aria-label": "Remove item" }, iconEl("close", "icon-sm"))
              : null;
          if (rmBtn) {
            rmBtn.addEventListener("click", function () {
              items.splice(cIdx, 1);
              syncLessonBlocksToDraft();
              render();
            });
          }
          rowsWrap.appendChild(el("div", { className: "notion-check-row" }, [cb, itemIn, rmBtn]));
        }
        const addItemBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, [
          iconEl("plus", "icon-sm"),
          "Add checklist item",
        ]);
        addItemBtn.addEventListener("click", function () {
          blk.items.push({ checked: false, text: "" });
          syncLessonBlocksToDraft();
          render();
        });
        box.appendChild(rowsWrap);
        box.appendChild(addItemBtn);
        return box;
      }

      const placeholderMap = {
        paragraph: "Write text, use **bold** or *italic*, or type / to add a block\u2026",
        callout: "Highlight a helpful tip, note, or safety reminder\u2026",
        quote: "Write a memorable quote or takeaway\u2026",
        bullet_list: "One bullet point per line\u2026",
        numbered_list: "One numbered step per line\u2026",
        code: "Paste a short snippet or command\u2026",
      };
      const ta = el("textarea", {
        className: "notion-field notion-field-p",
        rows: blk.type === "paragraph" ? "2" : "3",
        placeholder: placeholderMap[blk.type] || "Write here\u2026",
      });
      ta.value = blk.text || "";
      ta.addEventListener("input", function () {
        blk.text = ta.value;
        if (blk.type === "paragraph" && ta.value === "/") {
          blk.text = "";
          ta.value = "";
          state.blockPaletteOpen = true;
          syncLessonBlocksToDraft();
          render();
          return;
        }
        syncLessonBlocksToDraft();
      });

      if (blk.type === "callout") {
        const toneCls =
          blk.tone === "warning"
            ? "notion-callout notion-callout-warning"
            : blk.tone === "note"
              ? "notion-callout notion-callout-note"
              : "notion-callout notion-callout-tip";
        box.appendChild(el("div", { className: toneCls }, ta));
      } else if (blk.type === "quote") {
        box.appendChild(el("div", { className: "notion-quote-wrap" }, ta));
      } else if (blk.type === "code") {
        box.appendChild(el("div", { className: "notion-code-wrap" }, ta));
      } else {
        box.appendChild(ta);
      }

      return box;
    }

    function renderCourseStudio(perms) {
      const course = findCourseBySlug(state.activeCourseSlug);
      if (!course) {
        state.classroomView = "gallery";
        return renderClassroomGallery(perms);
      }

      const wrap = el("div", { className: "stack-lg" });
      const courseCover = resolveCourseCover(course, state.courseCoverOverrides);
      const courseLessons = getLessonsForCourse(course);
      const d = state.lessonDraft;
      const isDirectNip07 = canDirectNip07ClassroomSign();

      // Top Studio Bar
      const backBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, [
        iconEl("arrow-left", "icon-sm"),
        "Courses",
      ]);
      backBtn.addEventListener("click", function () {
        state.classroomView = "gallery";
        state.activeCourseSlug = null;
        render();
      });

      const barActions = [];
      if (perms.canWriteClassroom) {
        const mdFileInput = el("input", {
          type: "file",
          accept: ".md,.markdown,.txt,text/markdown,text/plain",
          className: "hidden-file-input",
        });
        mdFileInput.addEventListener("change", function () {
          const file = mdFileInput.files && mdFileInput.files[0];
          mdFileInput.value = "";
          if (!perms.canWriteClassroom || !file) return;
          const sizeNum = Number(file.size);
          if (!Number.isFinite(sizeNum) || sizeNum <= 0) {
            showToast("Markdown file is empty.", "danger");
            return;
          }
          if (sizeNum > MAX_MARKDOWN_IMPORT_BYTES) {
            showToast("Markdown file must be 64 KB or smaller.", "danger");
            return;
          }
          const onLoaded = function (rawText) {
            let parsed;
            try {
              parsed = parseMarkdownImport(rawText, file.name || "imported.md");
            } catch (parseErr) {
              showToast(parseErr ? parseErr.message : "Could not safely import Markdown file.", "danger");
              return;
            }
            const blank = makeBlankLessonDraft();
            blank.title = parsed.title;
            blank.slug = slugifyClassroomId(parsed.title);
            blank.courseSlug = course.d_slug;
            blank.content = parsed.markdown;
            state.lessonDraft = blank;
            state.lessonBlocks = parsed.blocks;
            state.lessonEditorMode = "blocks";
            render();
            showToast(
              parsed.hadUnsafeHtml
                ? "Imported Markdown into visual blocks (raw HTML removed safely)"
                : "Imported Markdown into visual blocks",
              "positive",
            );
          };
          if (typeof file.text === "function") {
            file.text().then(onLoaded).catch(function () {
              showToast("Could not read Markdown file", "danger");
            });
          } else if (typeof FileReader === "function") {
            const reader = new FileReader();
            reader.onload = function () {
              onLoaded(String(reader.result || ""));
            };
            reader.onerror = function () {
              showToast("Could not read Markdown file", "danger");
            };
            reader.readAsText(file);
          }
        });

        const importMdBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
          iconEl("upload", "icon-sm"),
          "Import .md",
        ]);
        importMdBtn.addEventListener("click", function () {
          mdFileInput.click();
        });

        const settingsBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
          iconEl("gear", "icon-sm"),
          "Course Settings",
        ]);
        settingsBtn.addEventListener("click", function () {
          startCourseWizard(course);
          render();
        });

        barActions.push(mdFileInput, importMdBtn, settingsBtn);
      }
      if (state.pendingSignRequests.length > 0) {
        const qBtn = el("button", { type: "button", className: "btn btn-primary btn-sm" }, [
          iconEl("phone", "icon-sm"),
          "Phone Queue (" + String(state.pendingSignRequests.length) + ")",
        ]);
        qBtn.addEventListener("click", function () {
          state.classroomView = "pending";
          state.classroomSubTab = "pending";
          render();
        });
        barActions.push(qBtn);
      }

      const studioThumb = createSafeImageEl(courseCover, course.title, "studio-course-thumb");
      hydrateCourseCoverImg(studioThumb, course);
      wrap.appendChild(
        el("div", { className: "studio-bar" }, [
          el("div", { className: "studio-bar-left" }, [
            backBtn,
            studioThumb,
            el("h3", { className: "studio-course-title", text: course.title }),
          ]),
          el("div", { className: "btn-row" }, barActions),
        ]),
      );

      // Left Pane: Lessons Outline for this course
      const outline = el("aside", { className: "studio-outline" });
      const addLessonBtn = perms.canWriteClassroom
        ? el("button", { type: "button", className: "btn btn-primary btn-sm" }, [
            iconEl("plus", "icon-sm"),
            "New Lesson",
          ])
        : null;
      if (addLessonBtn) {
        addLessonBtn.addEventListener("click", function () {
          loadLessonIntoStudio(null, course.d_slug);
          render();
        });
      }

      outline.appendChild(
        el("div", { className: "studio-outline-head" }, [
          el("h4", { className: "studio-outline-title", text: "Lessons (" + String(courseLessons.length) + ")" }),
          addLessonBtn,
        ]),
      );

      if (courseLessons.length === 0) {
        outline.appendChild(
          el("p", {
            className: "field-hint",
            text: "Write your first lesson on the right, or click Import .md above.",
          }),
        );
      } else {
        const list = el("div", { className: "studio-lesson-list" });
        for (let i = 0; i < courseLessons.length; i += 1) {
          const item = courseLessons[i];
          const l = item.lesson;
          const isActive = d.editingSlug === l.d_slug;
          const row = el(
            "button",
            {
              type: "button",
              className: isActive ? "studio-lesson-item is-active" : "studio-lesson-item",
              "aria-current": isActive ? "true" : null,
            },
            [
              el("span", { className: "studio-lesson-num", text: String(i + 1) }),
              el("div", { className: "studio-lesson-info" }, [
                el("span", { className: "studio-lesson-name", text: l.title }),
                el("span", {
                  className: "studio-lesson-sub",
                  text: (l.duration || "5 min") + (l.has_quiz ? " \u00B7 Quiz" : ""),
                }),
              ]),
            ],
          );
          row.addEventListener("click", function () {
            loadLessonIntoStudio(l, course.d_slug);
            render();
          });
          list.appendChild(row);
        }
        outline.appendChild(list);
      }

      // Right Pane: Notion-Style Visual Writing Canvas
      const canvas = el("section", { className: "studio-canvas" });

      const modeTabs = el("div", { className: "studio-mode-tabs", role: "tablist" });
      const modes = [
        { id: "blocks", icon: "edit", label: "Blocks" },
        { id: "preview", icon: "eye", label: "Preview" },
        { id: "quiz", icon: "quiz", label: d.attachQuiz ? "Quiz (" + String(d.questions.length) + ")" : "Quiz" },
      ];
      for (let i = 0; i < modes.length; i += 1) {
        const m = modes[i];
        const mBtn = el(
          "button",
          {
            type: "button",
            role: "tab",
            "aria-selected": state.lessonEditorMode === m.id ? "true" : "false",
            className: state.lessonEditorMode === m.id ? "studio-mode-btn is-active" : "studio-mode-btn",
          },
          [iconEl(m.icon, "icon-sm"), m.label],
        );
        mBtn.addEventListener("click", function () {
          syncLessonBlocksToDraft();
          state.lessonEditorMode = m.id;
          render();
        });
        modeTabs.appendChild(mBtn);
      }

      canvas.appendChild(
        el("div", { className: "studio-canvas-top" }, [
          el("span", {
            className: "pill pill-neutral",
            text: d.editingSlug ? "Editing Lesson" : "New Lesson in " + course.title,
          }),
          modeTabs,
        ]),
      );

      // Clean Notion Title + Summary
      const titleInput = el("input", {
        id: "lesson-title-input",
        className: "notion-title-input",
        type: "text",
        maxlength: "128",
        placeholder: "Lesson title\u2026",
        value: d.title,
      });
      titleInput.addEventListener("input", function () {
        d.title = titleInput.value;
        if (!d.editingSlug && !d.slugTouched) {
          d.slug = slugifyClassroomId(d.title);
        }
      });

      const summaryInput = el("input", {
        id: "lesson-summary-input",
        className: "notion-summary-input",
        type: "text",
        maxlength: "240",
        placeholder: "Add a short summary shown on lesson cards\u2026",
        value: d.summary,
      });
      summaryInput.addEventListener("input", function () {
        d.summary = summaryInput.value;
      });

      const durationIn = el("input", {
        className: "input",
        type: "text",
        maxlength: "32",
        placeholder: "5 min",
        value: d.duration,
      });
      durationIn.addEventListener("input", function () {
        d.duration = durationIn.value;
      });

      const formatSel = el("select", { className: "select" });
      for (let i = 0; i < LESSON_FORMATS.length; i += 1) {
        const fmt = LESSON_FORMATS[i];
        formatSel.appendChild(el("option", { value: fmt, selected: fmt === d.format, text: fmt }));
      }
      formatSel.addEventListener("change", function () {
        d.format = formatSel.value;
      });

      canvas.appendChild(titleInput);
      canvas.appendChild(summaryInput);
      canvas.appendChild(
        el("div", { className: "notion-meta-strip" }, [
          el("span", { className: "field-hint", text: "Duration" }),
          durationIn,
          el("span", { className: "field-hint", text: "Format" }),
          formatSel,
        ]),
      );

      if (state.lessonEditorMode === "blocks") {
        const blocksWrap = el("div", { className: "notion-blocks" });
        for (let i = 0; i < state.lessonBlocks.length; i += 1) {
          blocksWrap.appendChild(renderNotionBlockItem(state.lessonBlocks[i], i, state.lessonBlocks.length));
        }
        canvas.appendChild(blocksWrap);

        const addBlockToggle = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
          iconEl("plus", "icon-sm"),
          state.blockPaletteOpen ? "Close Block Menu" : "Add Block",
        ]);
        addBlockToggle.addEventListener("click", function () {
          state.blockPaletteOpen = !state.blockPaletteOpen;
          render();
        });
        canvas.appendChild(el("div", { className: "btn-row" }, [addBlockToggle]));

        if (state.blockPaletteOpen) {
          const palette = el("div", { className: "block-palette" });
          for (let i = 0; i < NOTION_BLOCK_TYPES.length; i += 1) {
            const bt = NOTION_BLOCK_TYPES[i];
            const pBtn = el("button", { type: "button", className: "block-palette-btn" }, [
              iconEl(bt.icon, "icon-sm"),
              bt.label,
            ]);
            pBtn.addEventListener("click", function () {
              state.lessonBlocks.push(createNotionBlock(bt.type));
              state.blockPaletteOpen = false;
              syncLessonBlocksToDraft();
              render();
            });
            palette.appendChild(pBtn);
          }
          canvas.appendChild(palette);
        }
      } else if (state.lessonEditorMode === "preview") {
        const previewBox = el("div", { className: "notion-preview" });
        renderNotionBlocksPreview(previewBox, state.lessonBlocks);
        canvas.appendChild(previewBox);
      } else {
        // Quiz Mode (QuizSchemaV1)
        const quizToggle = el("input", {
          id: "lesson-attach-quiz",
          type: "checkbox",
          checked: d.attachQuiz,
        });
        quizToggle.addEventListener("change", function () {
          d.attachQuiz = quizToggle.checked;
          if (d.attachQuiz && d.format === "Reading") d.format = "Quiz";
          if (d.attachQuiz && d.questions.length === 0) d.questions = [makeBlankQuizQuestion(1)];
          render();
        });

        canvas.appendChild(
          el("label", { className: "toggle-row", for: "lesson-attach-quiz" }, [
            el("div", null, [
              el("div", { className: "toggle-title" }, [iconEl("quiz", "icon-sm"), "Include Self-Check Quiz"]),
              el("div", { className: "toggle-desc", text: "Add multiple-choice questions learners answer offline." }),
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
            el("div", { className: "field" }, [
              el("label", { for: "quiz-pass-threshold", text: "Pass Score (%)" }),
              pctInput,
            ]),
          );

          for (let qIdx = 0; qIdx < d.questions.length; qIdx += 1) {
            const q = d.questions[qIdx];
            const qCard = el("div", { className: "quiz-question-card" });
            const rmQBtn =
              d.questions.length > 1
                ? el("button", { type: "button", className: "btn btn-danger btn-sm" }, [
                    iconEl("trash", "icon-sm icon-danger"),
                    "Remove",
                  ])
                : null;
            if (rmQBtn) {
              rmQBtn.addEventListener("click", function () {
                d.questions.splice(qIdx, 1);
                render();
              });
            }
            qCard.appendChild(
              el("div", { className: "merchant-head" }, [
                el("strong", { text: "Question " + String(qIdx + 1) }),
                rmQBtn,
              ]),
            );

            const promptIn = el("input", {
              className: "input",
              type: "text",
              placeholder: "Question prompt",
              value: q.prompt_plain_text,
            });
            promptIn.addEventListener("input", function () {
              q.prompt_plain_text = promptIn.value;
            });
            qCard.appendChild(promptIn);

            const radioName = "quiz-correct-q-" + String(qIdx);
            for (let cIdx = 0; cIdx < q.choices.length; cIdx += 1) {
              const ch = q.choices[cIdx];
              const radio = el("input", {
                type: "radio",
                name: radioName,
                checked: q.correct_choice_id === ch.id,
                title: "Mark as correct answer",
              });
              radio.addEventListener("change", function () {
                if (radio.checked) q.correct_choice_id = ch.id;
              });
              const chInput = el("input", {
                className: "input",
                type: "text",
                placeholder: "Choice " + ch.id.toUpperCase(),
                value: ch.text_plain_text,
              });
              chInput.addEventListener("input", function () {
                ch.text_plain_text = chInput.value;
              });
              qCard.appendChild(
                el("div", { className: "quiz-choice-row" }, [
                  radio,
                  el("span", { className: "pill pill-neutral mono", text: ch.id.toUpperCase() }),
                  chInput,
                ]),
              );
            }

            if (q.choices.length < 4) {
              const addChBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, [
                iconEl("plus", "icon-sm"),
                "Add Choice",
              ]);
              addChBtn.addEventListener("click", function () {
                const used = new Set(q.choices.map(function (x) { return x.id; }));
                const nextId = ["a", "b", "c", "d"].find(function (id) { return !used.has(id); }) || "c" + String(q.choices.length + 1);
                q.choices.push({ id: nextId, text_plain_text: "" });
                render();
              });
              qCard.appendChild(el("div", { className: "btn-row" }, [addChBtn]));
            }

            const expIn = el("input", {
              className: "input",
              type: "text",
              placeholder: "Optional explanation shown after answering",
              value: q.explanation_plain_text || "",
            });
            expIn.addEventListener("input", function () {
              q.explanation_plain_text = expIn.value;
            });
            qCard.appendChild(expIn);
            qb.appendChild(qCard);
          }

          const atQuestionCap = d.questions.length >= CLASSROOM_QUIZ_MAX_QUESTIONS;
          const addQBtn = el(
            "button",
            {
              type: "button",
              className: "btn btn-secondary btn-sm",
              disabled: atQuestionCap,
            },
            [iconEl("plus", "icon-sm"), "Add Question"],
          );
          addQBtn.addEventListener("click", function () {
            if (d.questions.length >= CLASSROOM_QUIZ_MAX_QUESTIONS) return;
            d.questions.push(makeBlankQuizQuestion(d.questions.length + 1));
            render();
          });
          qb.appendChild(
            el("div", { className: "btn-row" }, [
              addQBtn,
              el("span", {
                className: "field-hint",
                text: "Up to 20 questions per lesson quiz",
              }),
            ]),
          );
          canvas.appendChild(qb);
        }
      }

      // Publish Bar
      const publishBtn = el(
        "button",
        {
          type: "button",
          className: isDirectNip07 ? "btn btn-primary" : "btn btn-espresso",
          disabled: !perms.canWriteClassroom || state.classroomPublishing,
        },
        [
          iconEl(isDirectNip07 ? "key" : "send", isDirectNip07 ? "icon-sm" : "icon-sm icon-on-dark"),
          state.classroomPublishing
            ? "Publishing\u2026"
            : isDirectNip07
              ? "Sign & Publish Lesson"
              : "Send to Kijiji Phone to Sign",
        ],
      );
      publishBtn.addEventListener("click", async function () {
        if (!perms.canWriteClassroom || state.classroomPublishing) return;
        syncLessonBlocksToDraft();
        if (!d.slug) d.slug = slugifyClassroomId(d.title);
        d.courseSlug = course.d_slug;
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
          showToast(err ? err.message : "Check lesson title and content", "danger");
          return;
        }
        await publishOrQueueClassroomDraft(built, "Lesson");
      });

      canvas.appendChild(
        el("div", { className: "studio-publish-bar" }, [
          el("span", {
            className: "field-hint",
            text: isDirectNip07
              ? "Signed directly by your browser key."
              : "Sent to your Kijiji phone for approval & signing.",
          }),
          publishBtn,
        ]),
      );

      wrap.appendChild(el("div", { className: "studio-layout" }, [outline, canvas]));
      return wrap;
    }

    function renderClassroomPendingPanel() {
      const wrap = el("div", { className: "stack-lg" });
      const backBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, [
        iconEl("arrow-left", "icon-sm"),
        "Back to Courses",
      ]);
      backBtn.addEventListener("click", function () {
        state.classroomView = "gallery";
        state.classroomSubTab = "courses";
        render();
      });
      wrap.appendChild(el("div", { className: "btn-row" }, [backBtn]));

      const card = el("section", { className: "card" });
      const refreshBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
        iconEl("refresh", "icon-sm"),
        "Check Now",
      ]);
      refreshBtn.addEventListener("click", function () {
        loadClassroom(false).then(render);
      });

      card.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h3", { className: "card-title" }, [
              iconEl("phone"),
              "Phone Signing Queue (" + String(state.pendingSignRequests.length) + ")",
            ]),
            el("p", {
              className: "card-subtitle",
              text: "Open Workshop \u2192 Admin Dashboard Login on your Kijiji phone to approve and publish.",
            }),
          ]),
          refreshBtn,
        ]),
      );

      if (state.pendingSignRequests.length === 0) {
        card.appendChild(
          el("div", { className: "empty-state" }, [
            iconEl("check-circle", "icon-xl icon-positive"),
            el("p", { text: "All drafts signed. Queue is clear." }),
          ]),
        );
      } else {
        const list = el("div", { className: "stack-md" });
        for (let i = 0; i < state.pendingSignRequests.length; i += 1) {
          const req = state.pendingSignRequests[i];
          const kindLabel = req.kind === 30004 ? "Course" : "Lesson";
          const cancelBtn = el("button", { type: "button", className: "btn btn-danger btn-sm" }, [
            iconEl("trash", "icon-sm icon-danger"),
            "Cancel",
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
        card.appendChild(list);
      }
      wrap.appendChild(card);
      return wrap;
    }

    function renderClassroomTab(perms) {
      const wrap = el("div", { className: "stack-lg" });

      if (state.classroomView === "wizard") {
        wrap.appendChild(renderCourseWizard(perms));
      } else if (state.classroomView === "studio") {
        wrap.appendChild(renderCourseStudio(perms));
      } else if (state.classroomView === "pending") {
        wrap.appendChild(renderClassroomPendingPanel());
      } else {
        wrap.appendChild(renderClassroomGallery(perms));
      }

      return wrap;
    }

    // ==================== TAB: COMMUNITY PROFILE (ADR-0006 §15.2) ====================

    function ensureProfileMediaDataUrl(sha256) {
      if (!HEX64_RE.test(sha256)) return Promise.resolve(null);
      if (state.profileMediaCache.has(sha256)) {
        return Promise.resolve(state.profileMediaCache.get(sha256));
      }
      if (state.profileMediaFailed.has(sha256)) {
        return Promise.resolve(null);
      }
      if (state.profileMediaInFlight.has(sha256)) {
        return state.profileMediaInFlight.get(sha256);
      }
      const epoch = state.profileMediaEpoch;
      const job = api
        .fetchProfileMediaDataUrl(sha256)
        .then(function (dataUrl) {
          state.profileMediaInFlight.delete(sha256);
          if (epoch !== state.profileMediaEpoch) return null;
          if (isSafeImageDataUrl(dataUrl)) {
            if (state.profileMediaCache.size >= 32) {
              const oldestKey = state.profileMediaCache.keys().next().value;
              if (oldestKey) state.profileMediaCache.delete(oldestKey);
            }
            state.profileMediaCache.set(sha256, dataUrl);
            state.profileMediaFailed.delete(sha256);
            return dataUrl;
          }
          state.profileMediaFailed.add(sha256);
          return null;
        })
        .catch(function () {
          state.profileMediaInFlight.delete(sha256);
          if (epoch === state.profileMediaEpoch) {
            state.profileMediaFailed.add(sha256);
          }
          return null;
        });
      state.profileMediaInFlight.set(sha256, job);
      return job;
    }

    function cacheProfileMediaDataUrl(sha256, dataUrl) {
      if (!HEX64_RE.test(sha256) || !isSafeImageDataUrl(dataUrl)) return;
      if (state.profileMediaCache.size >= 32) {
        const oldestKey = state.profileMediaCache.keys().next().value;
        if (oldestKey) state.profileMediaCache.delete(oldestKey);
      }
      state.profileMediaCache.set(sha256, dataUrl);
      state.profileMediaFailed.delete(sha256);
    }

    async function uploadProfileMediaSlot(slot, selectedFile) {
      const urlField = slot === "avatar" ? "avatar_image_url" : "banner_image_url";
      const label = slot === "avatar" ? "Community avatar" : "Community banner";
      if (!state.profileDraft) return;

      const mime =
        typeof selectedFile.type === "string" ? selectedFile.type.split(";")[0].trim().toLowerCase() : "";
      if (!ALLOWED_COVER_MIMES.has(mime)) {
        state.profileMediaError[slot] = label + " must be JPEG, PNG, or WebP.";
        showToast(state.profileMediaError[slot], "danger");
        render();
        return;
      }
      const sizeNum = Number(selectedFile.size);
      if (!Number.isFinite(sizeNum) || sizeNum <= 0 || sizeNum > MAX_COVER_BYTES) {
        state.profileMediaError[slot] = label + " must be between 1 byte and 2 MB.";
        showToast(state.profileMediaError[slot], "danger");
        render();
        return;
      }

      const seq = (state.profileMediaSeq[slot] || 0) + 1;
      state.profileMediaSeq[slot] = seq;
      const epoch = state.profileMediaEpoch;
      const prevUrl = state.profileDraft[urlField];
      const prevPreview = state.profileMediaLocalPreview[slot];

      state.profileMediaUploading[slot] = true;
      state.profileMediaError[slot] = null;
      render();

      let localDataUrl = null;
      try {
        localDataUrl = await readCoverFileAsSafeDataUrl(selectedFile);
      } catch (readErr) {
        if (state.profileMediaSeq[slot] !== seq || epoch !== state.profileMediaEpoch) return;
        state.profileMediaUploading[slot] = false;
        state.profileMediaError[slot] = readErr ? readErr.message : "Could not preview image.";
        showToast(state.profileMediaError[slot], "danger");
        render();
        return;
      }

      if (state.profileMediaSeq[slot] !== seq || epoch !== state.profileMediaEpoch) return;
      state.profileMediaLocalPreview[slot] = localDataUrl;
      render();

      try {
        const uploaded = await api.uploadProfileMedia(selectedFile);
        if (state.profileMediaSeq[slot] !== seq || epoch !== state.profileMediaEpoch) return;
        if (state.profileDraft) {
          state.profileDraft[urlField] = uploaded.url;
        }
        cacheProfileMediaDataUrl(uploaded.sha256, localDataUrl);
        state.profileMediaUploading[slot] = false;
        state.profileMediaError[slot] = null;
        showToast(label + " uploaded \u2014 click Save Community Profile to apply", "positive");
      } catch (uploadErr) {
        if (state.profileMediaSeq[slot] !== seq || epoch !== state.profileMediaEpoch) return;
        if (state.profileDraft) {
          state.profileDraft[urlField] = prevUrl;
        }
        state.profileMediaLocalPreview[slot] = prevPreview;
        state.profileMediaUploading[slot] = false;
        state.profileMediaError[slot] = uploadErr ? uploadErr.message : "Could not upload image.";
        showToast(state.profileMediaError[slot], "danger");
      } finally {
        if (state.profileMediaSeq[slot] === seq && epoch === state.profileMediaEpoch) {
          render();
        }
      }
    }

    function renderProfileMediaPanel(perms, draft, slot) {
      const isAvatar = slot === "avatar";
      const urlField = isAvatar ? "avatar_image_url" : "banner_image_url";
      const currentUrl = draft[urlField];
      const localPreview = state.profileMediaLocalPreview[slot];
      const uploading = Boolean(state.profileMediaUploading[slot]);
      const errText = state.profileMediaError[slot];
      const titleText = isAvatar ? "Community Avatar" : "Community Banner";
      const hintText = isAvatar
        ? "Square emblem shown in directory cards and navigation (JPEG, PNG, or WebP up to 2 MB)."
        : "Wide header image shown on your community profile (JPEG, PNG, or WebP up to 2 MB).";

      const frame = el("div", { className: isAvatar ? "profile-avatar-frame" : "profile-banner-frame" });
      if (isSafeImageDataUrl(localPreview)) {
        frame.appendChild(createSafeImageEl(localPreview, titleText + " preview", "profile-media-img"));
      } else if (currentUrl) {
        const sha = extractBlossomCoverSha256(currentUrl);
        if (sha) {
          const cached = state.profileMediaCache.get(sha);
          if (isSafeImageDataUrl(cached)) {
            frame.appendChild(createSafeImageEl(cached, titleText + " preview", "profile-media-img"));
          } else {
            const expectedUrl = currentUrl;
            const epoch = state.profileMediaEpoch;
            frame.appendChild(
              el("span", {
                className: "profile-media-empty",
                text: state.profileMediaFailed.has(sha) ? "Preview unavailable" : "Loading preview\u2026",
              }),
            );
            ensureProfileMediaDataUrl(sha).then(function (dataUrl) {
              if (
                !frame.isConnected ||
                epoch !== state.profileMediaEpoch ||
                !state.profileDraft ||
                state.profileDraft[urlField] !== expectedUrl
              ) {
                return;
              }
              if (isSafeImageDataUrl(dataUrl)) {
                frame.replaceChildren(createSafeImageEl(dataUrl, titleText + " preview", "profile-media-img"));
              } else {
                frame.replaceChildren(el("span", { className: "profile-media-empty", text: "Preview unavailable" }));
              }
            });
          }
        }
      } else {
        frame.appendChild(
          el("div", { className: "profile-media-empty" }, [
            iconEl("image", "icon-lg"),
            el("span", { text: isAvatar ? "No avatar" : "No banner" }),
          ]),
        );
      }

      const controls = [];
      if (perms.canWriteProfile) {
        const uploadDisabled = uploading || state.profileSaving;
        const fileIn = el("input", {
          id: "profile-media-input-" + slot,
          className: "sr-only",
          type: "file",
          accept: "image/jpeg,image/png,image/webp",
          disabled: uploadDisabled,
        });
        fileIn.addEventListener("change", function () {
          const file = fileIn.files && fileIn.files[0];
          fileIn.value = "";
          if (!file) return;
          uploadProfileMediaSlot(slot, file);
        });
        const uploadBtnLabel = el(
          "label",
          {
            for: "profile-media-input-" + slot,
            className: uploadDisabled
              ? "btn btn-secondary btn-sm file-upload-trigger is-disabled"
              : "btn btn-secondary btn-sm file-upload-trigger",
          },
          [
            iconEl("upload", "icon-sm"),
            uploading
              ? "Uploading\u2026"
              : currentUrl || localPreview
                ? "Replace " + (isAvatar ? "Avatar" : "Banner")
                : "Upload " + (isAvatar ? "Avatar" : "Banner"),
          ],
        );

        const rowBtns = [el("div", { className: "file-upload-wrap" }, [fileIn, uploadBtnLabel])];

        if (currentUrl || localPreview) {
          const rmBtn = el(
            "button",
            {
              type: "button",
              className: "btn btn-danger btn-sm",
              disabled: uploadDisabled,
            },
            [iconEl("trash", "icon-sm icon-danger"), "Remove"],
          );
          rmBtn.addEventListener("click", function () {
            state.profileMediaSeq[slot] = (state.profileMediaSeq[slot] || 0) + 1;
            draft[urlField] = null;
            state.profileMediaLocalPreview[slot] = null;
            state.profileMediaUploading[slot] = false;
            state.profileMediaError[slot] = null;
            render();
          });
          rowBtns.push(rmBtn);
        }
        controls.push(el("div", { className: "btn-row" }, rowBtns));
      }

      if (uploading) {
        controls.push(renderStatusInline("caution", "Uploading image\u2026"));
      } else if (currentUrl) {
        controls.push(renderStatusInline("positive", "Image saved"));
      }

      if (errText) {
        controls.push(
          el("div", { className: "banner banner-danger", role: "alert" }, [
            iconEl("warning", "icon-sm icon-danger"),
            el("span", { text: errText }),
          ]),
        );
      }

      const panel = el("div", { className: "profile-media-card" }, [
        el("div", null, [
          el("strong", { text: titleText }),
          el("div", { className: "field-hint", text: hintText }),
        ]),
      ]);
      if (isAvatar) {
        panel.appendChild(
          el("div", { className: "profile-avatar-row" }, [
            frame,
            el("div", { className: "course-cover-controls" }, controls),
          ]),
        );
      } else {
        panel.appendChild(frame);
        panel.appendChild(el("div", { className: "course-cover-controls" }, controls));
      }
      return panel;
    }

    function renderProfileTab(perms) {
      const wrap = el("div", { className: "stack-lg" });

      if (!perms.canWriteProfile) {
        wrap.appendChild(
          el("div", { className: "banner banner-info" }, [
            iconEl("shield", "icon-sm"),
            el("span", {
              text: "Read-only preview. Only Owner or Board Admin roles can update community profile settings, media, or market categories.",
            }),
          ]),
        );
      }

      if (!state.profileLoaded || !state.profileDraft) {
        wrap.appendChild(
          el("section", { className: "card empty-state" }, [
            iconEl("home-heart", "icon-xl"),
            el("p", { text: state.profileLoading ? "Loading community profile\u2026" : "Community profile not loaded yet." }),
          ]),
        );
        return wrap;
      }

      const draft = state.profileDraft;
      const saved = state.communityProfile;
      const disabled = !perms.canWriteProfile || state.profileSaving;

      // Card 1: Identity & Discovery Form
      const idCard = el("section", { className: "card form-stack" });
      idCard.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h3", { className: "card-title" }, [iconEl("home-heart"), "Community Identity & Directory"]),
            el("p", {
              className: "card-subtitle",
              text: "Changes appear right away in the Kijiji app community directory and member welcome cards.",
            }),
          ]),
          saved && saved.updated_at_unix
            ? el("span", {
                className: "pill pill-neutral",
                text: "Updated " + formatUnixTime(saved.updated_at_unix),
              })
            : null,
        ]),
      );

      const nameIn = el("input", {
        id: "profile-display-name",
        className: "input",
        type: "text",
        maxlength: "64",
        required: true,
        disabled,
        placeholder: "e.g. Kimbo Circular Village",
        value: draft.display_name,
      });
      nameIn.addEventListener("input", function () {
        draft.display_name = nameIn.value;
      });

      const contactIn = el("input", {
        id: "profile-contact",
        className: "input",
        type: "text",
        maxlength: "128",
        disabled,
        placeholder: "e.g. stewards@community.example or npub1\u2026",
        value: draft.contact,
      });
      contactIn.addEventListener("input", function () {
        draft.contact = contactIn.value;
      });

      const descIn = el("textarea", {
        id: "profile-description",
        className: "textarea",
        rows: "3",
        maxlength: "500",
        disabled,
        placeholder: "Short description shown on public directory cards (0\u2013500 chars, no GPS coordinates).",
      });
      descIn.value = draft.description;
      descIn.addEventListener("input", function () {
        draft.description = descIn.value;
      });

      const welcomeIn = el("textarea", {
        id: "profile-welcome",
        className: "textarea",
        rows: "3",
        maxlength: "500",
        disabled,
        placeholder: "Friendly welcome message greeted to newly admitted members (0\u2013500 chars).",
      });
      welcomeIn.value = draft.welcome_message;
      welcomeIn.addEventListener("input", function () {
        draft.welcome_message = welcomeIn.value;
      });

      const langIn = el("input", {
        id: "profile-language",
        className: "input input-mono",
        type: "text",
        maxlength: "16",
        disabled,
        placeholder: "en",
        value: draft.default_language,
      });
      langIn.addEventListener("input", function () {
        draft.default_language = langIn.value.trim();
      });

      const langChips = el(
        "div",
        { className: "quick-chip-row" },
        LANGUAGE_PRESETS.map(function (code) {
          const btn = el("button", {
            type: "button",
            className: draft.default_language.toLowerCase() === code ? "quick-chip is-active" : "quick-chip",
            disabled,
            text: code,
          });
          btn.addEventListener("click", function () {
            draft.default_language = code;
            render();
          });
          return btn;
        }),
      );

      const currIn = el("input", {
        id: "profile-currency",
        className: "input input-mono",
        type: "text",
        maxlength: "4",
        disabled,
        placeholder: "KES",
        value: draft.default_currency,
      });
      currIn.addEventListener("input", function () {
        draft.default_currency = currIn.value.toUpperCase();
      });

      const currChips = el(
        "div",
        { className: "quick-chip-row" },
        CURRENCY_PRESETS.map(function (code) {
          const btn = el("button", {
            type: "button",
            className: draft.default_currency.toUpperCase() === code ? "quick-chip is-active" : "quick-chip",
            disabled,
            text: code,
          });
          btn.addEventListener("click", function () {
            draft.default_currency = code;
            render();
          });
          return btn;
        }),
      );

      idCard.appendChild(
        el("div", { className: "form-grid-2" }, [
          el("div", { className: "field" }, [
            el("label", { for: "profile-display-name", text: "Community Name (1\u201364 chars)" }),
            nameIn,
          ]),
          el("div", { className: "field" }, [
            el("label", { for: "profile-contact", text: "Operator Contact (optional, max 128 chars)" }),
            contactIn,
          ]),
        ]),
      );

      idCard.appendChild(
        el("div", { className: "field" }, [
          el("label", { for: "profile-description", text: "Community Description (max 500 chars)" }),
          descIn,
        ]),
      );

      idCard.appendChild(
        el("div", { className: "field" }, [
          el("label", { for: "profile-welcome", text: "Member Welcome Message (max 500 chars)" }),
          welcomeIn,
        ]),
      );

      idCard.appendChild(
        el("div", { className: "form-grid-2" }, [
          el("div", { className: "field" }, [
            el("label", { for: "profile-language", text: "Default Language (2\u201316 chars, e.g. en, sw)" }),
            langIn,
            langChips,
          ]),
          el("div", { className: "field" }, [
            el("label", { for: "profile-currency", text: "Default Currency (3\u20134 uppercase letters)" }),
            currIn,
            currChips,
          ]),
        ]),
      );

      wrap.appendChild(idCard);

      // Card 2: Community Avatar & Banner Media
      const mediaCard = el("section", { className: "card form-stack" });
      mediaCard.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h3", { className: "card-title" }, [iconEl("image"), "Community Avatar & Banner"]),
            el("p", {
              className: "card-subtitle",
              text: "Stored on your community media server with automatic photo metadata stripping.",
            }),
          ]),
        ]),
      );
      mediaCard.appendChild(
        el("div", { className: "profile-media-grid" }, [
          renderProfileMediaPanel(perms, draft, "avatar"),
          renderProfileMediaPanel(perms, draft, "banner"),
        ]),
      );
      wrap.appendChild(mediaCard);

      // Card 3: Custom Market Categories Builder (1..=20)
      const catCard = el("section", { className: "card form-stack" });
      const cats = Array.isArray(draft.market_categories) ? draft.market_categories : [];

      const resetCatsBtn = perms.canWriteProfile
        ? el(
            "button",
            {
              type: "button",
              className: "btn btn-ghost btn-sm",
              disabled,
            },
            [iconEl("refresh", "icon-sm"), "Reset to Defaults"],
          )
        : null;
      if (resetCatsBtn) {
        resetCatsBtn.addEventListener("click", function () {
          draft.market_categories = DEFAULT_MARKET_CATEGORIES.slice();
          state.profileCategoryInput = "";
          render();
          showToast("Restored 12 canonical default market categories (unsaved)", "info");
        });
      }

      catCard.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h3", { className: "card-title" }, [iconEl("list"), "Custom Market Categories"]),
            el("p", {
              className: "card-subtitle",
              text: "Members choose from this ordered list when posting local Market listings (1 to 20 unique categories, 2\u201332 chars each).",
            }),
          ]),
          el("div", { className: "btn-row" }, [
            el("span", {
              className: cats.length >= MARKET_CATEGORIES_MAX ? "pill pill-bitcoin" : "pill pill-neutral",
              text: String(cats.length) + " / " + String(MARKET_CATEGORIES_MAX),
            }),
            resetCatsBtn,
          ]),
        ]),
      );

      if (perms.canWriteProfile) {
        const addCatIn = el("input", {
          id: "profile-add-category",
          className: "input",
          type: "text",
          maxlength: "32",
          disabled: disabled || cats.length >= MARKET_CATEGORIES_MAX,
          placeholder:
            cats.length >= MARKET_CATEGORIES_MAX
              ? "Maximum of 20 categories reached"
              : "Add a category (e.g. Solar & Energy, Books, Seeds\u2026)",
          value: state.profileCategoryInput,
        });
        addCatIn.addEventListener("input", function () {
          state.profileCategoryInput = addCatIn.value;
        });

        const addCategoryAction = function () {
          if (cats.length >= MARKET_CATEGORIES_MAX) {
            showToast("Maximum of 20 market categories allowed", "danger");
            return;
          }
          const check = validateSingleMarketCategory(state.profileCategoryInput);
          if (!check.ok) {
            showToast(check.reason, "danger");
            return;
          }
          const lower = check.value.toLowerCase();
          if (cats.some(function (c) { return c.toLowerCase() === lower; })) {
            showToast('Category "' + check.value + '" already exists', "danger");
            return;
          }
          draft.market_categories.push(check.value);
          state.profileCategoryInput = "";
          render();
        };

        addCatIn.addEventListener("keydown", function (evt) {
          if (evt.key === "Enter") {
            evt.preventDefault();
            addCategoryAction();
          }
        });

        const addCatBtn = el(
          "button",
          {
            type: "button",
            className: "btn btn-secondary",
            disabled: disabled || cats.length >= MARKET_CATEGORIES_MAX,
          },
          [iconEl("plus", "icon-sm"), "Add Category"],
        );
        addCatBtn.addEventListener("click", addCategoryAction);

        catCard.appendChild(el("div", { className: "category-add-row" }, [addCatIn, addCatBtn]));
      }

      const catList = el("div", { className: "category-list" });
      for (let i = 0; i < cats.length; i += 1) {
        const label = cats[i];
        const rowActions = [];
        if (perms.canWriteProfile) {
          const upBtn = el(
            "button",
            {
              type: "button",
              className: "notion-icon-btn",
              title: "Move up",
              "aria-label": "Move " + label + " up",
              disabled: disabled || i === 0,
            },
            iconEl("arrow-up", "icon-sm"),
          );
          upBtn.addEventListener("click", function () {
            if (i <= 0) return;
            const tmp = draft.market_categories[i - 1];
            draft.market_categories[i - 1] = draft.market_categories[i];
            draft.market_categories[i] = tmp;
            render();
          });

          const downBtn = el(
            "button",
            {
              type: "button",
              className: "notion-icon-btn",
              title: "Move down",
              "aria-label": "Move " + label + " down",
              disabled: disabled || i === cats.length - 1,
            },
            iconEl("arrow-down", "icon-sm"),
          );
          downBtn.addEventListener("click", function () {
            if (i >= draft.market_categories.length - 1) return;
            const tmp = draft.market_categories[i + 1];
            draft.market_categories[i + 1] = draft.market_categories[i];
            draft.market_categories[i] = tmp;
            render();
          });

          const delBtn = el(
            "button",
            {
              type: "button",
              className: "notion-icon-btn",
              title: cats.length <= MARKET_CATEGORIES_MIN ? "At least 1 category is required" : "Remove category",
              "aria-label": "Remove " + label,
              disabled: disabled || cats.length <= MARKET_CATEGORIES_MIN,
            },
            iconEl("trash", "icon-sm icon-danger"),
          );
          delBtn.addEventListener("click", function () {
            if (draft.market_categories.length <= MARKET_CATEGORIES_MIN) {
              showToast("At least 1 market category is required", "danger");
              return;
            }
            draft.market_categories.splice(i, 1);
            render();
          });
          rowActions.push(upBtn, downBtn, delBtn);
        }

        catList.appendChild(
          el("div", { className: "category-item" }, [
            el("div", { className: "category-item-left" }, [
              el("span", { className: "category-index", text: String(i + 1) }),
              el("span", { className: "category-label", text: label }),
            ]),
            rowActions.length > 0 ? el("div", { className: "notion-block-actions" }, rowActions) : null,
          ]),
        );
      }
      catCard.appendChild(catList);
      wrap.appendChild(catCard);

      // Save Action Bar (Owner | BoardAdmin)
      if (perms.canWriteProfile) {
        const mediaBusy = Boolean(state.profileMediaUploading.avatar || state.profileMediaUploading.banner);
        const saveBtn = el(
          "button",
          {
            type: "button",
            className: "btn btn-primary",
            disabled: state.profileSaving || mediaBusy,
          },
          [
            iconEl("check-circle", "icon-sm"),
            state.profileSaving
              ? "Saving Profile\u2026"
              : mediaBusy
                ? "Waiting for media upload\u2026"
                : "Save Community Profile",
          ],
        );
        saveBtn.addEventListener("click", async function () {
          if (state.profileSaving || mediaBusy) return;
          const displayName = String(draft.display_name || "").trim();
          const description = String(draft.description || "").trim();
          const welcomeMsg = String(draft.welcome_message || "").trim();
          const contact = String(draft.contact || "").trim();
          const defaultLang = String(draft.default_language || "").trim();
          const defaultCurr = String(draft.default_currency || "").trim().toUpperCase();

          if (!displayName || Array.from(displayName).length > 64) {
            showToast("Community Name is required (1 to 64 characters)", "danger");
            return;
          }
          for (const [label, val] of [
            ["Community Name", displayName],
            ["Description", description],
            ["Welcome Message", welcomeMsg],
            ["Contact", contact],
          ]) {
            if (hasForbiddenControlOrBidi(val, label === "Description" || label === "Welcome Message")) {
              showToast(label + " contains forbidden control or invisible characters", "danger");
              return;
            }
            if (containsGpsPattern(val)) {
              showToast(label + " cannot include GPS coordinates or map URLs", "danger");
              return;
            }
            if (!detectRawHtmlOrScript(val).ok) {
              showToast(label + " cannot include raw HTML or scripts", "danger");
              return;
            }
          }
          const catCheck = validateMarketCategories(draft.market_categories);
          if (!catCheck.ok) {
            showToast(catCheck.reason, "danger");
            return;
          }

          state.profileSaving = true;
          render();
          try {
            const updated = await api.putCommunityProfile({
              display_name: displayName,
              description,
              welcome_message: welcomeMsg,
              contact,
              default_language: defaultLang,
              default_currency: defaultCurr,
              tourist_can_post_general: Boolean(draft.tourist_can_post_general),
              market_categories: catCheck.categories,
              avatar_image_url: draft.avatar_image_url || null,
              banner_image_url: draft.banner_image_url || null,
            });
            const norm = normalizeCommunityProfile(updated);
            state.communityProfile = norm;
            state.profileDraft = cloneProfileToDraft(norm);
            state.townsquareTouristCanPost = norm.tourist_can_post_general;
            state.profileMediaLocalPreview = { avatar: null, banner: null };
            showToast("Community profile saved!", "positive");
          } catch (err) {
            showToast(err ? err.message : "Could not save community profile", "danger");
          } finally {
            state.profileSaving = false;
            render();
          }
        });

        wrap.appendChild(
          el("section", { className: "card" }, [
            el("div", { className: "wizard-footer" }, [
              el("span", {
                className: "field-hint",
                text: "Saving updates how your community appears in the Kijiji app.",
              }),
              saveBtn,
            ]),
          ]),
        );
      }

      return wrap;
    }

    // ==================== SHARED GOVERNANCE PHONE SIGNING STRIP (gsq_) ====================

    async function cancelGovernanceSignReq(reqId) {
      try {
        await api.cancelGovernanceSignRequest(reqId);
        showToast("Cancelled pending phone signature request", "positive");
        if (state.activeTab === "townsquare") {
          await loadTownsquare(false);
        } else if (state.activeTab === "chats") {
          await loadChats(false);
        } else {
          const res = await api.getPendingGovernanceSignRequests();
          state.pendingGovernanceSignRequests = (Array.isArray(res && res.requests) ? res.requests : []).map(
            normalizeGovernanceSignRequest,
          );
          syncGovSignPendingPolling();
        }
        render();
      } catch (err) {
        showToast(err ? err.message : "Could not cancel governance signature request", "danger");
      }
    }

    function renderGovernancePendingStrip(targetTab) {
      const tab = targetTab || state.activeTab;
      const filtered = filterGovernanceSignRequestsForTab(state.pendingGovernanceSignRequests, tab);
      if (filtered.length === 0) return null;

      const box = el("section", { className: "pending-sign-card", role: "status" });
      const checkBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
        iconEl("refresh", "icon-sm"),
        "Check Now",
      ]);
      checkBtn.addEventListener("click", function () {
        if (tab === "townsquare") {
          loadTownsquare(false).then(render);
        } else {
          loadChats(false).then(render);
        }
      });

      box.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h3", { className: "card-title" }, [
              iconEl("phone"),
              "Pending Governance Signatures on Your Phone (" + String(filtered.length) + ")",
            ]),
            el("p", {
              className: "card-subtitle",
              text: "Open Workshop \u2192 Admin Dashboard Login in your Kijiji phone app to sign with your own key. Auto-checking every 3 seconds\u2026",
            }),
          ]),
          checkBtn,
        ]),
      );

      for (let i = 0; i < filtered.length; i += 1) {
        const req = filtered[i];
        const kindLabel = req.kind === 30078 ? "Official Group" : "Announcement";
        const cancelBtn = el("button", { type: "button", className: "btn btn-danger btn-sm" }, [
          iconEl("close", "icon-sm icon-danger"),
          "Cancel",
        ]);
        cancelBtn.addEventListener("click", function () {
          cancelGovernanceSignReq(req.req_id);
        });

        const pills = [
          el("span", { className: "pill pill-gold", text: kindLabel }),
          el("strong", { text: req.summary_label || req.target_slug }),
        ];
        if (req.kind === 1 && req.pin_after_publish) {
          pills.push(el("span", { className: "pill pill-bitcoin", text: "Pin on publish" }));
        }

        box.appendChild(
          el("div", { className: "pending-sign-item" }, [
            el("div", null, [
              el("div", { className: "merchant-meta" }, pills),
              el("div", {
                className: "field-hint mono",
                "data-gov-sign-expires": String(req.expires_at_unix),
                text: "Expires in " + formatCountdownSeconds(req.expires_at_unix),
              }),
            ]),
            cancelBtn,
          ]),
        );
      }

      return box;
    }

    // ==================== TAB: TOWNSQUARE MODERATION & ANNOUNCEMENTS (ADR-0006 §15.3 / §16.4) ====================

    function renderTownsquareReasonDrawer(target, onConfirm) {
      const isRemove = target.type === "remove";
      const presets = isRemove
        ? ["Spam or commercial flooding", "Scam or malicious link", "Harassment or abusive content", "Off-topic violation"]
        : ["Reviewed \u2014 follows community guidelines", "Duplicate or false report"];

      const drawer = el("div", {
        className: isRemove ? "inline-reason-drawer inline-reason-drawer-danger" : "inline-reason-drawer",
      });

      const reasonIn = el("input", {
        className: "input",
        type: "text",
        maxlength: "128",
        required: true,
        disabled: state.townsquareActionBusy,
        placeholder: isRemove
          ? "Required reason for removing this post (1\u2013128 chars)\u2026"
          : "Required reason for dismissing reports (1\u2013128 chars)\u2026",
        value: state.townsquareActionReason,
      });
      reasonIn.addEventListener("input", function () {
        state.townsquareActionReason = reasonIn.value;
      });

      const chips = el(
        "div",
        { className: "quick-chip-row" },
        presets.map(function (p) {
          const btn = el("button", {
            type: "button",
            className: "quick-chip",
            disabled: state.townsquareActionBusy,
            text: p,
          });
          btn.addEventListener("click", function () {
            state.townsquareActionReason = p;
            reasonIn.value = p;
          });
          return btn;
        }),
      );

      const confirmBtn = el(
        "button",
        {
          type: "button",
          className: isRemove ? "btn btn-danger-solid btn-sm" : "btn btn-primary btn-sm",
          disabled: state.townsquareActionBusy,
        },
        [
          iconEl(isRemove ? "trash" : "check-circle", isRemove ? "icon-sm icon-on-dark" : "icon-sm"),
          state.townsquareActionBusy
            ? "Saving\u2026"
            : isRemove
              ? "Confirm Remove Post"
              : "Confirm Dismiss Reports",
        ],
      );
      confirmBtn.addEventListener("click", onConfirm);

      const cancelBtn = el(
        "button",
        {
          type: "button",
          className: "btn btn-ghost btn-sm",
          disabled: state.townsquareActionBusy,
          text: "Cancel",
        },
      );
      cancelBtn.addEventListener("click", function () {
        state.townsquareActionTarget = null;
        state.townsquareActionReason = "";
        render();
      });

      drawer.appendChild(
        el("strong", {
          text: isRemove
            ? "Remove Post from Townsquare (recorded in audit log)"
            : "Dismiss Pending Reports (recorded in audit log)",
        }),
      );
      drawer.appendChild(reasonIn);
      drawer.appendChild(chips);
      drawer.appendChild(el("div", { className: "btn-row" }, [confirmBtn, cancelBtn]));
      return drawer;
    }

    async function executeTownsquareModerationAction() {
      const target = state.townsquareActionTarget;
      if (!target || state.townsquareActionBusy) return;
      const reason = String(state.townsquareActionReason || "").trim();
      if (!reason || reason.length > 128) {
        showToast("Enter an audit reason between 1 and 128 characters", "danger");
        return;
      }
      state.townsquareActionBusy = true;
      render();
      try {
        if (target.type === "remove") {
          await api.removeTownsquarePost(target.eventId, reason);
          showToast("Post removed and tombstoned in audit log", "positive");
        } else {
          await api.dismissTownsquareReport(target.eventId, reason);
          showToast("Pending report signals dismissed", "positive");
        }
        state.townsquareActionTarget = null;
        state.townsquareActionReason = "";
        await loadTownsquare(false);
      } catch (err) {
        if (err && err.status === 403) {
          showToast(
            err.message || "Action forbidden: Moderators cannot remove Steward-authored posts.",
            "danger",
          );
        } else {
          showToast(err ? err.message : "Moderation action failed", "danger");
        }
      } finally {
        state.townsquareActionBusy = false;
        render();
      }
    }

    async function publishAnnouncementAction(mode) {
      if (state.townsquarePublishing) return;
      let built;
      try {
        built = buildAnnouncementEventDraft({
          content: state.townsquareAnnouncementBody,
          pin: state.townsquareAnnouncementPin,
        });
      } catch (err) {
        showToast(err ? err.message : "Check announcement message text", "danger");
        return;
      }

      state.townsquarePublishing = true;
      render();
      try {
        if (mode === "nip07") {
          const signed = await api.signNostrEventNip07(built.event);
          await api.publishTownsquareAnnouncement(signed, built.pin_after_publish);
          showToast("Official announcement signed and published live!", "positive");
        } else {
          await api.createGovernanceSignRequest({
            kind: 1,
            tags: built.event.tags,
            content: built.event.content,
            summary_label: built.summary_label,
            pin_after_publish: built.pin_after_publish,
          });
          showToast(
            "Announcement queued \u2014 open Workshop \u2192 Admin Dashboard Login on your Kijiji phone to sign",
            "positive",
          );
        }
        state.townsquareAnnouncementBody = "";
        state.townsquareAnnouncementPin = false;
        await loadTownsquare(false);
      } catch (err) {
        showToast(err ? err.message : "Could not publish announcement", "danger");
      } finally {
        state.townsquarePublishing = false;
        render();
      }
    }

    function renderTownsquareTab(perms) {
      const wrap = el("div", { className: "stack-lg" });

      if (!state.townsquareLoaded && state.townsquareLoading) {
        wrap.appendChild(
          el("section", { className: "card empty-state" }, [
            iconEl("megaphone", "icon-xl"),
            el("p", { text: "Loading Townsquare moderation queue & announcements\u2026" }),
          ]),
        );
        return wrap;
      }

      // 1. Top Policy Bar + Confidential E2EE Reports Notice
      const policyCard = el("section", { className: "card form-stack" });
      const touristToggle = el("input", {
        id: "townsquare-tourist-policy",
        type: "checkbox",
        checked: state.townsquareTouristCanPost,
        disabled: !perms.canPublishAnnouncements || state.townsquarePolicySaving,
      });
      touristToggle.addEventListener("change", async function () {
        if (!perms.canPublishAnnouncements || state.townsquarePolicySaving) return;
        const nextVal = touristToggle.checked;
        state.townsquarePolicySaving = true;
        render();
        try {
          const res = await api.putTownsquarePolicy(nextVal);
          const applied = Boolean(res && res.tourist_can_post_general);
          state.townsquareTouristCanPost = applied;
          if (state.communityProfile) state.communityProfile.tourist_can_post_general = applied;
          if (state.profileDraft) state.profileDraft.tourist_can_post_general = applied;
          showToast(
            applied
              ? "Visiting Tourists can now post in #general"
              : "Visiting Tourists restricted to read-only in #general",
            "positive",
          );
        } catch (err) {
          showToast(err ? err.message : "Could not update #general Tourist posting policy", "danger");
        } finally {
          state.townsquarePolicySaving = false;
          render();
        }
      });

      policyCard.appendChild(
        el("div", { className: "card-header" }, [
          el("h3", { className: "card-title" }, [iconEl("shield"), "Townsquare Policy"]),
          el("span", {
            className: state.townsquareTouristCanPost ? "pill pill-positive" : "pill pill-neutral",
            text: state.townsquareTouristCanPost ? "Tourists Can Post in #general" : "Members Only in #general",
          }),
        ]),
      );

      policyCard.appendChild(
        el("label", { className: "toggle-row", for: "townsquare-tourist-policy" }, [
          el("div", null, [
            el("div", { className: "toggle-title" }, [
              iconEl("tourist", "icon-sm"),
              "Allow visiting Tourists to post in #general",
            ]),
            el("div", {
              className: "toggle-desc",
              text: perms.canPublishAnnouncements
                ? "Takes effect immediately for visiting tourists in #general."
                : "Managed by Owner or Board Admin roles.",
            }),
          ]),
          touristToggle,
        ]),
      );

      policyCard.appendChild(
        el("div", { className: "banner banner-info" }, [
          iconEl("info", "icon-sm"),
          el("span", { text: state.townsquareEncryptedNotice }),
        ]),
      );
      wrap.appendChild(policyCard);

      // Pending Governance Phone Signatures Slot
      const pendingSlot = el("div", { id: "townsquare-gov-pending-slot" });
      const pendingStrip = renderGovernancePendingStrip("townsquare");
      if (pendingStrip) pendingSlot.appendChild(pendingStrip);
      wrap.appendChild(pendingSlot);

      // 2. Reported Posts Queue (Flat Hairline Sheet)
      const reportedCard = el("section", { className: "card form-stack" });
      reportedCard.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h3", { className: "card-title" }, [
              iconEl("warning", state.townsquareReportedPosts.length > 0 ? "icon-danger" : ""),
              "Reported Posts Queue",
            ]),
            el("p", {
              className: "card-subtitle",
              text: "Member report flags sorted by priority. Removing a post hides it from members and clears all pending flags.",
            }),
          ]),
          renderStatusInline(
            state.townsquareReportedPosts.length > 0 ? "danger" : "positive",
            state.townsquareReportedPosts.length > 0
              ? String(state.townsquareReportedPosts.length) + " waiting"
              : "Queue clear",
          ),
        ]),
      );

      if (state.townsquareReportedPosts.length === 0) {
        reportedCard.appendChild(
          el("div", { className: "empty-state" }, [
            iconEl("check-circle", "icon-xl icon-positive"),
            el("p", { text: "No reported Townsquare posts waiting for review." }),
          ]),
        );
      } else {
        const list = el("div", { className: "feed-list" });
        for (let i = 0; i < state.townsquareReportedPosts.length; i += 1) {
          const item = state.townsquareReportedPosts[i];
          const badges = [
            el("span", {
              className: "pill pill-danger",
              text: String(item.report_count) + " report" + (item.report_count === 1 ? "" : "s"),
            }),
            el("span", { className: "pill pill-neutral", text: formatTownsquareKindLabel(item.kind) }),
            el("span", { className: "pill pill-neutral", text: "#" + item.channel_scope }),
          ];
          for (let c = 0; c < item.categories.length; c += 1) {
            const cat = item.categories[c];
            const meta = REPORT_CATEGORY_META[cat] || { label: cat, cls: "pill pill-neutral" };
            badges.push(el("span", { className: meta.cls, text: meta.label }));
          }

          const row = el("article", { className: "feed-row" }, [
            el("div", { className: "merchant-head" }, [
              renderIdentityLockup({
                pubkey: item.pubkey,
                displayName: item.author_display_name,
                handle: item.author_handle,
                avatarSha256: item.author_avatar_sha256,
                size: "md",
              }),
              el("span", {
                className: "field-hint",
                title: "Post ID: " + item.event_id,
                text: item.latest_report_at_unix
                  ? "Reported " + formatUnixTime(item.latest_report_at_unix)
                  : formatUnixTime(item.created_at),
              }),
            ]),
            el("div", { className: "merchant-meta" }, badges),
            el("div", { className: "feed-body-text", text: item.content_preview || "(empty content)" }),
          ]);

          if (perms.canModerateTownsquare) {
            const rmBtn = el("button", { type: "button", className: "btn btn-danger btn-sm" }, [
              iconEl("trash", "icon-sm icon-danger"),
              "Remove Post",
            ]);
            rmBtn.addEventListener("click", function () {
              state.townsquareActionTarget = { type: "remove", eventId: item.event_id };
              state.townsquareActionReason = "";
              render();
            });

            const dismissBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
              iconEl("check-circle", "icon-sm"),
              "Dismiss Reports",
            ]);
            dismissBtn.addEventListener("click", function () {
              state.townsquareActionTarget = { type: "dismiss", eventId: item.event_id };
              state.townsquareActionReason = "";
              render();
            });

            row.appendChild(el("div", { className: "btn-row" }, [rmBtn, dismissBtn]));

            if (state.townsquareActionTarget && state.townsquareActionTarget.eventId === item.event_id) {
              row.appendChild(
                renderTownsquareReasonDrawer(state.townsquareActionTarget, executeTownsquareModerationAction),
              );
            }
          }

          list.appendChild(row);
        }
        reportedCard.appendChild(list);
      }
      wrap.appendChild(reportedCard);

      // 3. Official Announcements Section
      const annCard = el("section", { className: "card form-stack" });
      annCard.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h3", { className: "card-title" }, [iconEl("megaphone"), "Official Announcements (#announcements)"]),
            el("p", {
              className: "card-subtitle",
              text: "Pin up to 2 official community announcements to the top of Townsquare.",
            }),
          ]),
          el("span", {
            className: "pill pill-gold",
            text: String(state.townsquarePinnedIds.length) + " / 2 pinned",
          }),
        ]),
      );

      if (perms.canPublishAnnouncements) {
        const composer = el("div", { className: "composer-card" });
        const bodyTa = el("textarea", {
          id: "announcement-composer-body",
          className: "textarea",
          rows: "3",
          maxlength: "4096",
          disabled: state.townsquarePublishing,
          placeholder: "Write an official community announcement (plain text, zero HTML or GPS coordinates)\u2026",
        });
        bodyTa.value = state.townsquareAnnouncementBody;
        bodyTa.addEventListener("input", function () {
          state.townsquareAnnouncementBody = bodyTa.value;
        });

        const pinCb = el("input", {
          id: "announcement-composer-pin",
          type: "checkbox",
          checked: state.townsquareAnnouncementPin,
          disabled: state.townsquarePublishing,
        });
        pinCb.addEventListener("change", function () {
          state.townsquareAnnouncementPin = pinCb.checked;
        });

        // Uniform single context-aware signing CTA (matching Classroom, ADR-0006 §16.4)
        const isDirectSigner = canDirectNip07ClassroomSign();
        const signActionBtn = el(
          "button",
          {
            type: "button",
            className: isDirectSigner ? "btn btn-primary" : "btn btn-espresso",
            disabled: state.townsquarePublishing,
          },
          [
            iconEl(isDirectSigner ? "key" : "phone", isDirectSigner ? "icon-sm" : "icon-sm icon-on-dark"),
            state.townsquarePublishing
              ? "Publishing\u2026"
              : isDirectSigner
                ? "Sign & Publish Announcement"
                : "Send to Kijiji Phone to Sign",
          ],
        );
        signActionBtn.addEventListener("click", function () {
          publishAnnouncementAction(isDirectSigner ? "nip07" : "phone");
        });

        composer.appendChild(el("strong", { text: "New Official Announcement" }));
        composer.appendChild(bodyTa);
        composer.appendChild(
          el("label", { className: "toggle-row", for: "announcement-composer-pin" }, [
            el("div", null, [
              el("div", { className: "toggle-title", text: "Pin immediately" }),
              el("div", {
                className: "toggle-desc",
                text: "Places this announcement at the top of Townsquare (keeps newest 2).",
              }),
            ]),
            pinCb,
          ]),
        );
        composer.appendChild(
          el("div", { className: "studio-publish-bar" }, [
            el("span", {
              className: "field-hint",
              text: isDirectSigner
                ? "Signed directly by your browser key."
                : "Sent to your Kijiji phone for approval & signing.",
            }),
            signActionBtn,
          ]),
        );
        annCard.appendChild(composer);
      }

      if (state.townsquareAnnouncements.length === 0) {
        annCard.appendChild(
          el("div", { className: "empty-state" }, [
            el("p", { text: "No official announcements published yet." }),
          ]),
        );
      } else {
        const annList = el("div", { className: "feed-list" });
        for (let i = 0; i < state.townsquareAnnouncements.length; i += 1) {
          const ann = state.townsquareAnnouncements[i];
          const isPinned = Boolean(ann.is_pinned || state.townsquarePinnedIds.includes(ann.event_id));
          const rowCls = isPinned ? "feed-row feed-row-pinned" : "feed-row";

          const actions = [];
          if (perms.canPublishAnnouncements) {
            const atLimit = !isPinned && state.townsquarePinnedIds.length >= 2;
            const pinBtn = el(
              "button",
              {
                type: "button",
                className: "btn btn-secondary btn-sm",
                disabled: atLimit,
                title: atLimit ? "Maximum 2 pinned announcements \u2014 unpin one first" : "",
              },
              [isPinned ? "Unpin" : "Pin to Top"],
            );
            pinBtn.addEventListener("click", async function () {
              const nextPins = isPinned
                ? state.townsquarePinnedIds.filter(function (id) { return id !== ann.event_id; })
                : [ann.event_id].concat(state.townsquarePinnedIds).slice(0, 2);
              try {
                const res = await api.putAnnouncementPins(nextPins);
                state.townsquarePinnedIds = Array.isArray(res && res.pinned_announcement_ids)
                  ? res.pinned_announcement_ids
                  : nextPins;
                showToast(isPinned ? "Announcement unpinned" : "Announcement pinned to top", "positive");
                await loadTownsquare(true);
                render();
              } catch (err) {
                showToast(err ? err.message : "Could not update pinned announcements", "danger");
              }
            });
            actions.push(pinBtn);
          }

          if (perms.canModerateTownsquare) {
            const rmBtn = el("button", { type: "button", className: "btn btn-danger btn-sm" }, [
              iconEl("trash", "icon-sm icon-danger"),
              "Remove",
            ]);
            rmBtn.addEventListener("click", function () {
              state.townsquareActionTarget = { type: "remove", eventId: ann.event_id };
              state.townsquareActionReason = "";
              render();
            });
            actions.push(rmBtn);
          }

          const itemEl = el("article", { className: rowCls }, [
            el("div", { className: "merchant-head" }, [
              el("div", { className: "merchant-meta" }, [
                renderIdentityLockup({
                  pubkey: ann.pubkey,
                  displayName: ann.author_display_name,
                  handle: ann.author_handle,
                  avatarSha256: ann.author_avatar_sha256,
                  size: "md",
                }),
                isPinned ? el("span", { className: "pill pill-gold", text: "Pinned" }) : null,
              ]),
              el("span", { className: "field-hint", text: formatUnixTime(ann.created_at) }),
            ]),
            el("div", { className: "feed-body-text", text: ann.content }),
            actions.length > 0 ? el("div", { className: "btn-row" }, actions) : null,
          ]);

          if (state.townsquareActionTarget && state.townsquareActionTarget.eventId === ann.event_id) {
            itemEl.appendChild(
              renderTownsquareReasonDrawer(state.townsquareActionTarget, executeTownsquareModerationAction),
            );
          }
          annList.appendChild(itemEl);
        }
        annCard.appendChild(annList);
      }
      wrap.appendChild(annCard);

      // 4. Recent Community Posts Feed
      const feedCard = el("section", { className: "card form-stack" });
      feedCard.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h3", { className: "card-title" }, [iconEl("list"), "Recent Community Posts"]),
            el("p", {
              className: "card-subtitle",
              text: "Public local Townsquare notes, market listings, and calendar events (private channels and DMs are excluded).",
            }),
          ]),
          el("span", {
            className: "pill pill-neutral",
            text: String(state.townsquareRecentPosts.length) + " posts",
          }),
        ]),
      );

      const searchIn = el("input", {
        id: "townsquare-search-input",
        className: "input toolbar-search",
        type: "search",
        placeholder: "Filter by content, author name, @handle, or channel\u2026",
        value: state.townsquareSearch,
      });
      searchIn.addEventListener("input", function () {
        state.townsquareSearch = searchIn.value;
        render();
        const refocused = document.getElementById("townsquare-search-input");
        if (refocused) {
          refocused.focus();
          refocused.setSelectionRange(refocused.value.length, refocused.value.length);
        }
      });

      const kindFilters = [
        { id: "all", label: "All" },
        { id: "1", label: "Notes" },
        { id: "30402", label: "Market" },
        { id: "events", label: "Events" },
      ];
      const filterPills = el(
        "div",
        { className: "pill-group" },
        kindFilters.map(function (kf) {
          const btn = el("button", {
            type: "button",
            className: state.townsquareKindFilter === kf.id ? "filter-pill is-active" : "filter-pill",
            text: kf.label,
          });
          btn.addEventListener("click", function () {
            state.townsquareKindFilter = kf.id;
            render();
          });
          return btn;
        }),
      );
      feedCard.appendChild(el("div", { className: "toolbar" }, [searchIn, filterPills]));

      const q = state.townsquareSearch.trim().toLowerCase();
      const filteredPosts = state.townsquareRecentPosts.filter(function (p) {
        if (state.townsquareKindFilter === "1" && p.kind !== 1) return false;
        if (state.townsquareKindFilter === "30402" && p.kind !== 30402) return false;
        if (state.townsquareKindFilter === "events" && p.kind !== 31922 && p.kind !== 31923) return false;
        if (!q) return true;
        const npub = pubkeyHexToNpub(p.pubkey);
        const handle = p.author_handle || findMemberHandleByPubkey(p.pubkey) || "";
        const dn = p.author_display_name || "";
        return (
          p.content_preview.toLowerCase().includes(q) ||
          p.channel_scope.toLowerCase().includes(q) ||
          dn.toLowerCase().includes(q) ||
          handle.toLowerCase().includes(q) ||
          p.pubkey.includes(q) ||
          npub.toLowerCase().includes(q)
        );
      });

      if (filteredPosts.length === 0) {
        feedCard.appendChild(
          el("div", { className: "empty-state" }, [
            el("p", {
              text:
                state.townsquareRecentPosts.length === 0
                  ? "No public Townsquare posts yet."
                  : "No posts match your current search or filter.",
            }),
          ]),
        );
      } else {
        const postList = el("div", { className: "feed-list" });
        for (let i = 0; i < filteredPosts.length; i += 1) {
          const post = filteredPosts[i];
          const pills = [
            el("span", { className: "pill pill-neutral", text: formatTownsquareKindLabel(post.kind) }),
            el("span", { className: "pill pill-neutral", text: "#" + post.channel_scope }),
          ];
          if (post.report_count > 0) {
            pills.push(
              el("span", {
                className: "pill pill-danger",
                text: String(post.report_count) + " report" + (post.report_count === 1 ? "" : "s"),
              }),
            );
          }

          const rmBtn = perms.canModerateTownsquare
            ? el("button", { type: "button", className: "btn btn-danger btn-sm" }, [
                iconEl("trash", "icon-sm icon-danger"),
                "Remove Post",
              ])
            : null;
          if (rmBtn) {
            rmBtn.addEventListener("click", function () {
              state.townsquareActionTarget = { type: "remove", eventId: post.event_id };
              state.townsquareActionReason = "";
              render();
            });
          }

          const postEl = el("article", { className: "feed-row" }, [
            el("div", { className: "merchant-head" }, [
              renderIdentityLockup({
                pubkey: post.pubkey,
                displayName: post.author_display_name,
                handle: post.author_handle,
                avatarSha256: post.author_avatar_sha256,
                size: "md",
              }),
              el("span", {
                className: "field-hint",
                title: "Post ID: " + post.event_id,
                text: formatUnixTime(post.created_at),
              }),
            ]),
            el("div", { className: "merchant-meta" }, pills),
            el("div", { className: "feed-body-text", text: post.content_preview || "(empty content)" }),
            rmBtn ? el("div", { className: "btn-row" }, [rmBtn]) : null,
          ]);

          if (
            state.townsquareActionTarget &&
            state.townsquareActionTarget.eventId === post.event_id &&
            state.townsquareActionTarget.type === "remove"
          ) {
            postEl.appendChild(
              renderTownsquareReasonDrawer(state.townsquareActionTarget, executeTownsquareModerationAction),
            );
          }
          postList.appendChild(postEl);
        }
        feedCard.appendChild(postList);
      }
      wrap.appendChild(feedCard);

      return wrap;
    }

    // ==================== TAB: NIP-29 GROUP CHATS (ADR-0006 §15.4) ====================

    function renderChatsReasonDrawer(actionObj, onConfirm) {
      const isArchive = actionObj.type === "archive";
      const isRestore = actionObj.type === "restore";
      const isRemoveMsg = actionObj.type === "remove_msg";
      const presets = isArchive
        ? ["Spam or off-topic flooding", "Abusive or unsafe group activity", "Duplicate or abandoned group"]
        : isRestore
          ? ["Board review approved restoration", "Archived in error"]
          : ["Spam message", "Harassment or abuse", "Scam or malicious link"];

      const drawer = el("div", {
        className: isRestore ? "inline-reason-drawer" : "inline-reason-drawer inline-reason-drawer-danger",
      });

      const reasonIn = el("input", {
        className: "input",
        type: "text",
        maxlength: "128",
        required: true,
        disabled: state.chatsGroupActionBusy,
        placeholder: "Required audit reason (1\u2013128 chars)\u2026",
        value: state.chatsGroupActionReason,
      });
      reasonIn.addEventListener("input", function () {
        state.chatsGroupActionReason = reasonIn.value;
      });

      const chips = el(
        "div",
        { className: "quick-chip-row" },
        presets.map(function (p) {
          const btn = el("button", {
            type: "button",
            className: "quick-chip",
            disabled: state.chatsGroupActionBusy,
            text: p,
          });
          btn.addEventListener("click", function () {
            state.chatsGroupActionReason = p;
            reasonIn.value = p;
          });
          return btn;
        }),
      );

      const confirmLabel = isArchive
        ? "Confirm Emergency Archive"
        : isRestore
          ? "Confirm Restore Group"
          : "Confirm Remove Message";

      const confirmBtn = el(
        "button",
        {
          type: "button",
          className: isRestore ? "btn btn-positive btn-sm" : "btn btn-danger-solid btn-sm",
          disabled: state.chatsGroupActionBusy,
        },
        [
          iconEl(
            isRestore ? "check-circle" : isRemoveMsg ? "trash" : "block",
            isRestore ? "icon-sm" : "icon-sm icon-on-dark",
          ),
          state.chatsGroupActionBusy ? "Saving\u2026" : confirmLabel,
        ],
      );
      confirmBtn.addEventListener("click", onConfirm);

      const cancelBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-sm",
        disabled: state.chatsGroupActionBusy,
        text: "Cancel",
      });
      cancelBtn.addEventListener("click", function () {
        state.chatsGroupAction = null;
        state.chatsGroupActionReason = "";
        render();
      });

      drawer.appendChild(el("strong", { text: actionObj.label || confirmLabel }));
      drawer.appendChild(reasonIn);
      drawer.appendChild(chips);
      drawer.appendChild(el("div", { className: "btn-row" }, [confirmBtn, cancelBtn]));
      return drawer;
    }

    async function executeChatsAction() {
      const act = state.chatsGroupAction;
      if (!act || state.chatsGroupActionBusy) return;
      const reason = String(state.chatsGroupActionReason || "").trim();
      if (!reason || reason.length > 128) {
        showToast("Enter an audit reason between 1 and 128 characters", "danger");
        return;
      }
      state.chatsGroupActionBusy = true;
      render();
      try {
        if (act.type === "archive") {
          await api.archiveCommunityGroup(act.slug, reason);
          showToast("Group archived and active subscriptions closed", "positive");
          await loadChats(false);
        } else if (act.type === "restore") {
          await api.restoreCommunityGroup(act.slug, reason);
          showToast("Community group restored", "positive");
          await loadChats(false);
        } else if (act.type === "remove_msg") {
          await api.removeGroupMessage(act.targetId, reason);
          showToast("Message removed and tombstoned in audit log", "positive");
          if (state.chatsInspectSlug) {
            await loadGroupMessagesForSlug(state.chatsInspectSlug);
          }
          await loadChats(true);
        }
        state.chatsGroupAction = null;
        state.chatsGroupActionReason = "";
      } catch (err) {
        showToast(err ? err.message : "Could not complete chat moderation action", "danger");
      } finally {
        state.chatsGroupActionBusy = false;
        render();
      }
    }

    async function publishOfficialGroupAction(mode) {
      if (state.chatsPublishing) return;
      const creatorPubkey = (state.me && state.me.pubkey) || "";
      let built;
      try {
        built = buildOfficialGroupEventDraft({
          name: state.chatsCreateDraft.name,
          slugPrefix: state.chatsCreateDraft.slugTouched ? state.chatsCreateDraft.slugPrefix : "",
          description: state.chatsCreateDraft.description,
          accessMode: state.chatsCreateDraft.accessMode,
          creatorPubkey,
        });
      } catch (err) {
        showToast(err ? err.message : "Check group name, slug, and description", "danger");
        return;
      }

      state.chatsPublishing = true;
      render();
      try {
        if (mode === "nip07") {
          const signed = await api.signNostrEventNip07(built.event);
          await api.publishOfficialGroup(signed);
          showToast("Official group signed and published live!", "positive");
        } else {
          await api.createGovernanceSignRequest({
            kind: 30078,
            tags: built.event.tags,
            content: built.event.content,
            summary_label: built.summary_label,
            pin_after_publish: false,
          });
          showToast(
            "Group queued \u2014 open Workshop \u2192 Admin Dashboard Login on your Kijiji phone to sign",
            "positive",
          );
        }
        state.chatsCreateModalOpen = false;
        state.chatsCreateDraft = makeBlankGroupDraft();
        await loadChats(false);
        restoreDialogFocus();
      } catch (err) {
        showToast(err ? err.message : "Could not publish community group", "danger");
      } finally {
        state.chatsPublishing = false;
        render();
      }
    }

    function renderCreateGroupModal(perms) {
      if (!state.chatsCreateModalOpen || !perms.canManageChats) return null;
      const d = state.chatsCreateDraft;
      const creatorPubkey = (state.me && state.me.pubkey) || "";
      const slugSeed = d.slugTouched && d.slugPrefix.trim() ? d.slugPrefix : d.name;
      const previewSlug = buildOfficialGroupSlugPreview(slugSeed, creatorPubkey);
      const dTagPreview = HEX64_RE.test(creatorPubkey.toLowerCase())
        ? "kijiji/group/" + previewSlug + "/" + creatorPubkey.toLowerCase()
        : "kijiji/group/" + previewSlug;

      const closeCreateGroupModal = function () {
        if (state.chatsPublishing) return;
        state.chatsCreateModalOpen = false;
        render();
        restoreDialogFocus();
      };

      const closeBtn = el(
        "button",
        {
          type: "button",
          className: "btn btn-ghost btn-sm",
          disabled: state.chatsPublishing,
          "aria-label": "Close modal",
        },
        iconEl("close", "icon-sm"),
      );
      closeBtn.addEventListener("click", closeCreateGroupModal);

      const slugPreviewNode = el("span", { className: "slug-preview-value", text: previewSlug });
      const dTagPreviewNode = el("span", { className: "field-hint mono", text: "Identifier: " + dTagPreview });
      const updateSlugPreview = function () {
        const nextSeed = d.slugTouched && d.slugPrefix.trim() ? d.slugPrefix : d.name;
        const nextSlug = buildOfficialGroupSlugPreview(nextSeed, creatorPubkey);
        slugPreviewNode.textContent = nextSlug;
        dTagPreviewNode.textContent =
          "Identifier: " +
          (HEX64_RE.test(creatorPubkey.toLowerCase())
            ? "kijiji/group/" + nextSlug + "/" + creatorPubkey.toLowerCase()
            : "kijiji/group/" + nextSlug);
      };

      const nameIn = el("input", {
        id: "create-group-name",
        className: "input",
        type: "text",
        maxlength: "64",
        required: true,
        disabled: state.chatsPublishing,
        placeholder: "e.g. Farmers Market Growers",
        value: d.name,
      });
      nameIn.addEventListener("input", function () {
        d.name = nameIn.value;
        if (!d.slugTouched) {
          d.slugPrefix = normalizeGroupSlugPrefix(d.name);
        }
        updateSlugPreview();
      });

      const prefixIn = el("input", {
        id: "create-group-slug-prefix",
        className: "input input-mono",
        type: "text",
        maxlength: "11",
        disabled: state.chatsPublishing,
        placeholder: "e.g. farmers (auto from name, max 11 chars)",
        value: d.slugTouched ? d.slugPrefix : "",
      });
      prefixIn.addEventListener("input", function () {
        d.slugTouched = prefixIn.value.trim().length > 0;
        d.slugPrefix = prefixIn.value;
        updateSlugPreview();
      });

      const descIn = el("textarea", {
        id: "create-group-desc",
        className: "textarea",
        rows: "3",
        maxlength: "280",
        disabled: state.chatsPublishing,
        placeholder: "Short description of this community group (0\u2013280 chars)\u2026",
      });
      descIn.value = d.description;
      descIn.addEventListener("input", function () {
        d.description = descIn.value;
      });
      descIn.addEventListener("blur", function () {
        const collapsed = descIn.value.replace(/\r?\n+/g, " ").trim();
        d.description = collapsed;
        descIn.value = collapsed;
      });

      const modeSel = el(
        "select",
        {
          id: "create-group-mode",
          className: "select",
          disabled: state.chatsPublishing,
        },
        [
          el("option", {
            value: "open_community",
            selected: d.accessMode === "open_community",
            text: "Open Community (any admitted community member may join & chat)",
          }),
          el("option", {
            value: "invite_only",
            selected: d.accessMode === "invite_only",
            text: "Invite Only (only creator and explicitly added members may join)",
          }),
        ],
      );
      modeSel.addEventListener("change", function () {
        d.accessMode = modeSel.value === "invite_only" ? "invite_only" : "open_community";
      });

      // Uniform single context-aware signing CTA (matching Classroom & Townsquare)
      const isDirectSigner = canDirectNip07ClassroomSign();
      const publishBtn = el(
        "button",
        {
          type: "button",
          className: isDirectSigner ? "btn btn-primary" : "btn btn-espresso",
          disabled: state.chatsPublishing,
        },
        [
          iconEl(isDirectSigner ? "key" : "phone", isDirectSigner ? "icon-sm" : "icon-sm icon-on-dark"),
          state.chatsPublishing
            ? "Publishing\u2026"
            : isDirectSigner
              ? "Sign & Publish Group"
              : "Send to Kijiji Phone to Sign",
        ],
      );
      publishBtn.addEventListener("click", function () {
        publishOfficialGroupAction(isDirectSigner ? "nip07" : "phone");
      });

      const cancelBtn = el("button", {
        type: "button",
        className: "btn btn-ghost",
        disabled: state.chatsPublishing,
        text: "Cancel",
      });
      cancelBtn.addEventListener("click", closeCreateGroupModal);

      const dialog = el(
        "div",
        {
          className: "modal-dialog",
          role: "dialog",
          "aria-modal": "true",
          "aria-labelledby": "create-group-modal-title",
          tabindex: "-1",
        },
        [
          el("div", { className: "modal-header" }, [
            el("div", null, [
              el("h3", { id: "create-group-modal-title", className: "card-title" }, [
                iconEl("chat-bubble"),
                "Create Official Community Group",
              ]),
              el("p", {
                className: "card-subtitle",
                text: "Create a new official chat group visible to members in the Kijiji app.",
              }),
            ]),
            closeBtn,
          ]),
          el("div", { className: "form-stack" }, [
            el("div", { className: "field" }, [
              el("label", { for: "create-group-name", text: "Group Name (1\u201364 chars)" }),
              nameIn,
            ]),
            el("div", { className: "field" }, [
              el("label", { for: "create-group-desc", text: "Description (optional, max 280 chars)" }),
              descIn,
            ]),
            el("div", { className: "field" }, [
              el("label", { for: "create-group-mode", text: "Who Can Join" }),
              modeSel,
            ]),
            el("details", { className: "tech-details" }, [
              el("summary", { text: "Technical details (Group ID)" }),
              el("div", { className: "tech-details-body" }, [
                el("div", { className: "field" }, [
                  el("label", { for: "create-group-slug-prefix", text: "Custom ID Prefix (optional, max 11 chars)" }),
                  prefixIn,
                ]),
                el("div", null, [el("span", { className: "field-hint", text: "Group ID: " }), slugPreviewNode]),
                dTagPreviewNode,
              ]),
            ]),
          ]),
          el("div", { className: "btn-row" }, [publishBtn, cancelBtn]),
        ],
      );

      const backdrop = el("div", { className: "modal-backdrop" }, dialog);
      backdrop.addEventListener("click", function (evt) {
        if (evt.target === backdrop) {
          closeCreateGroupModal();
        }
      });
      return backdrop;
    }

    function renderChatsTab(perms) {
      const wrap = el("div", { className: "stack-lg" });

      // 1. Non-Negotiable E2EE Privacy Boundary Notice Banner
      wrap.appendChild(
        el("section", { className: "e2ee-boundary-banner", role: "note" }, [
          el("div", { className: "e2ee-boundary-icon" }, iconEl("shield", "icon-lg icon-on-dark")),
          el("div", null, [
            el("h3", { className: "e2ee-boundary-title", text: "End-to-End Encrypted Privacy Boundary" }),
            el("p", { className: "e2ee-boundary-text", text: state.chatsE2eeNotice }),
          ]),
        ]),
      );

      // Pending Governance Phone Signatures Slot
      const pendingSlot = el("div", { id: "chats-gov-pending-slot" });
      const pendingStrip = renderGovernancePendingStrip("chats");
      if (pendingStrip) pendingSlot.appendChild(pendingStrip);
      wrap.appendChild(pendingSlot);

      if (!state.chatsLoaded && state.chatsLoading) {
        wrap.appendChild(
          el("section", { className: "card empty-state" }, [
            iconEl("chat-bubble", "icon-xl"),
            el("p", { text: "Loading official channels and community groups\u2026" }),
          ]),
        );
        return wrap;
      }

      // 2. Official Role Channels Card (Read-Only Reference)
      const officialCard = el("section", { className: "card form-stack" });
      officialCard.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h3", { className: "card-title" }, [iconEl("shield"), "Official Role Channels"]),
            el("p", {
              className: "card-subtitle",
              text: "Built-in community channels with automatic role access. Counts only (#board-private messages are never shown here).",
            }),
          ]),
          el("span", { className: "pill pill-neutral", text: "Read-only" }),
        ]),
      );

      if (state.chatsOfficialChannels.length === 0) {
        officialCard.appendChild(
          el("p", { className: "field-hint", text: "Official channel summary will appear once loaded." }),
        );
      } else {
        const chGrid = el("div", { className: "official-channels-grid" });
        for (let i = 0; i < state.chatsOfficialChannels.length; i += 1) {
          const ch = state.chatsOfficialChannels[i];
          const cleanSlug = String(ch.slug || "").replace(/^#+/, "");
          const isBoardPrivate = cleanSlug === "board-private";
          const rawLabel = String(ch.label || "").trim();
          const showSecondaryLabel =
            rawLabel !== "" && rawLabel.replace(/^#+/, "").toLowerCase() !== cleanSlug.toLowerCase();
          chGrid.appendChild(
            el("div", { className: "official-channel-tile" }, [
              el("div", { className: "merchant-head" }, [
                el("strong", { text: "#" + cleanSlug }),
                el("span", {
                  className: isBoardPrivate ? "pill pill-espresso" : "pill pill-neutral",
                  text: isBoardPrivate
                    ? "Private \u00B7 " + String(ch.message_count)
                    : String(ch.message_count) + " msg" + (ch.message_count === 1 ? "" : "s"),
                }),
              ]),
              showSecondaryLabel ? el("span", { className: "toggle-title", text: rawLabel }) : null,
              el("span", { className: "field-hint", text: ch.allowed_summary }),
            ]),
          );
        }
        officialCard.appendChild(chGrid);
      }
      wrap.appendChild(officialCard);

      // 3. Community Groups List
      const groupsCard = el("section", { className: "card form-stack" });
      const newGroupBtn = perms.canManageChats
        ? el("button", { type: "button", className: "btn btn-primary" }, [
            iconEl("plus", "icon-sm"),
            "New Official Group",
          ])
        : null;
      if (newGroupBtn) {
        newGroupBtn.addEventListener("click", function () {
          captureDialogTrigger(newGroupBtn);
          state.chatsCreateDraft = makeBlankGroupDraft();
          state.chatsCreateModalOpen = true;
          render();
        });
      }

      groupsCard.appendChild(
        el("div", { className: "card-header" }, [
          el("div", null, [
            el("h3", { className: "card-title" }, [
              iconEl("chat-bubble"),
              "Community Groups (" + String(state.chatsCommunityGroups.length) + ")",
            ]),
            el("p", {
              className: "card-subtitle",
              text: "Inspect messages in community chat groups, archive abusive groups, or restore archived groups.",
            }),
          ]),
          newGroupBtn,
        ]),
      );

      const searchIn = el("input", {
        id: "chats-search-input",
        className: "input toolbar-search",
        type: "search",
        placeholder: "Search groups by name, creator, or ID\u2026",
        value: state.chatsSearch,
      });
      searchIn.addEventListener("input", function () {
        state.chatsSearch = searchIn.value;
        render();
        const refocused = document.getElementById("chats-search-input");
        if (refocused) {
          refocused.focus();
          refocused.setSelectionRange(refocused.value.length, refocused.value.length);
        }
      });

      const statusFilters = [
        { id: "all", label: "All" },
        { id: "active", label: "Active" },
        { id: "archived", label: "Archived" },
      ];
      const filterPills = el(
        "div",
        { className: "pill-group" },
        statusFilters.map(function (sf) {
          const btn = el("button", {
            type: "button",
            className: state.chatsFilter === sf.id ? "filter-pill is-active" : "filter-pill",
            text: sf.label,
          });
          btn.addEventListener("click", function () {
            state.chatsFilter = sf.id;
            render();
          });
          return btn;
        }),
      );
      groupsCard.appendChild(el("div", { className: "toolbar" }, [searchIn, filterPills]));

      const q = state.chatsSearch.trim().toLowerCase();
      const filteredGroups = state.chatsCommunityGroups.filter(function (g) {
        if (state.chatsFilter === "active" && g.is_archived) return false;
        if (state.chatsFilter === "archived" && !g.is_archived) return false;
        if (!q) return true;
        const npub = pubkeyHexToNpub(g.creator_pubkey);
        return (
          g.name.toLowerCase().includes(q) ||
          g.slug.toLowerCase().includes(q) ||
          g.description.toLowerCase().includes(q) ||
          String(g.creator_display_name || "").toLowerCase().includes(q) ||
          String(g.creator_handle || "").toLowerCase().includes(q) ||
          g.creator_pubkey.includes(q) ||
          npub.toLowerCase().includes(q)
        );
      });

      if (filteredGroups.length === 0) {
        groupsCard.appendChild(
          el("div", { className: "empty-state" }, [
            iconEl("chat-bubble", "icon-xl"),
            el("p", {
              text:
                state.chatsCommunityGroups.length === 0
                  ? "No community chat groups yet. Create an official group to get started."
                  : "No community groups match your current filter.",
            }),
          ]),
        );
      } else {
        const list = el("div", { className: "feed-list" });
        for (let i = 0; i < filteredGroups.length; i += 1) {
          const g = filteredGroups[i];
          const isInspecting = state.chatsInspectSlug === g.slug;

          const badges = [
            renderStatusInline(g.is_archived ? "danger" : "positive", g.is_archived ? "Archived" : "Active"),
            el("span", {
              className: g.access_mode === "invite_only" ? "pill pill-gold" : "pill pill-neutral",
              text: g.access_mode === "invite_only" ? "Invite Only" : "Open Community",
            }),
            el("span", {
              className: "field-hint",
              text:
                String(g.message_count) +
                " message" +
                (g.message_count === 1 ? "" : "s") +
                " \u00B7 " +
                String(g.member_count) +
                " member" +
                (g.member_count === 1 ? "" : "s"),
            }),
          ];

          const actionBtns = [];
          const inspectBtn = el(
            "button",
            {
              type: "button",
              className: "btn btn-secondary btn-sm",
            },
            [iconEl("eye", "icon-sm"), isInspecting ? "Hide Messages" : "Inspect Messages"],
          );
          inspectBtn.addEventListener("click", function () {
            if (state.chatsInspectSlug === g.slug) {
              state.chatsInspectSlug = null;
              state.chatsInspectMessages = [];
              render();
            } else {
              loadGroupMessagesForSlug(g.slug);
            }
          });
          actionBtns.push(inspectBtn);

          if (!g.is_archived && perms.canModerateChats) {
            const archiveBtn = el("button", { type: "button", className: "btn btn-danger btn-sm" }, [
              iconEl("block", "icon-sm icon-danger"),
              "Emergency Archive",
            ]);
            archiveBtn.addEventListener("click", function () {
              state.chatsGroupAction = {
                type: "archive",
                slug: g.slug,
                targetId: g.slug,
                label: "Emergency Archive " + g.name,
              };
              state.chatsGroupActionReason = "";
              render();
            });
            actionBtns.push(archiveBtn);
          }

          if (g.is_archived && perms.canManageChats) {
            const restoreBtn = el("button", { type: "button", className: "btn btn-positive btn-sm" }, [
              iconEl("check-circle", "icon-sm"),
              "Restore Group",
            ]);
            restoreBtn.addEventListener("click", function () {
              state.chatsGroupAction = {
                type: "restore",
                slug: g.slug,
                targetId: g.slug,
                label: "Restore Community Group " + g.name,
              };
              state.chatsGroupActionReason = "";
              render();
            });
            actionBtns.push(restoreBtn);
          }

          const gCard = el("article", { className: "feed-row" }, [
            el("div", { className: "merchant-head" }, [
              el("h4", { className: "merchant-name", text: g.name }),
              el("span", {
                className: "field-hint",
                text: "Updated " + formatUnixTime(g.updated_at_unix || g.created_at_unix),
              }),
            ]),
            el("div", { className: "merchant-meta" }, badges),
            g.description ? el("p", { className: "merchant-detail-line", text: g.description }) : null,
            g.is_archived && g.archived_reason
              ? el("div", { className: "banner banner-danger" }, [
                  iconEl("block", "icon-sm icon-danger"),
                  el("span", { text: "Archived reason: " + g.archived_reason }),
                ])
              : null,
            el("div", { className: "merchant-head" }, [
              el("div", { className: "merchant-meta" }, [
                el("span", { className: "field-hint", text: "Created by" }),
                renderIdentityLockup({
                  pubkey: g.creator_pubkey,
                  displayName: g.creator_display_name,
                  handle: g.creator_handle,
                  avatarSha256: g.creator_avatar_sha256,
                  size: "sm",
                }),
              ]),
              el("div", { className: "btn-row" }, actionBtns),
            ]),
            el("details", { className: "tech-details" }, [
              el("summary", { text: "Technical details" }),
              el("div", { className: "tech-details-body mono", text: "Group ID: " + g.slug }),
            ]),
          ]);

          if (
            state.chatsGroupAction &&
            state.chatsGroupAction.slug === g.slug &&
            (state.chatsGroupAction.type === "archive" || state.chatsGroupAction.type === "restore")
          ) {
            gCard.appendChild(renderChatsReasonDrawer(state.chatsGroupAction, executeChatsAction));
          }

          // Inline Messages Inspector
          if (isInspecting) {
            const drawer = el("div", { className: "group-messages-drawer" });
            const reloadMsgsBtn = el("button", { type: "button", className: "btn btn-ghost btn-sm" }, [
              iconEl("refresh", "icon-sm"),
              "Reload",
            ]);
            reloadMsgsBtn.addEventListener("click", function () {
              loadGroupMessagesForSlug(g.slug);
            });

            drawer.appendChild(
              el("div", { className: "merchant-head" }, [
                el("strong", {
                  text: "Recent Messages in " + g.name + " (up to 100 newest)",
                }),
                reloadMsgsBtn,
              ]),
            );

            if (state.chatsInspectLoading) {
              drawer.appendChild(el("p", { className: "field-hint", text: "Loading group messages\u2026" }));
            } else if (state.chatsInspectMessages.length === 0) {
              drawer.appendChild(el("p", { className: "field-hint", text: "No messages recorded in this group yet." }));
            } else {
              for (let mIdx = 0; mIdx < state.chatsInspectMessages.length; mIdx += 1) {
                const msg = state.chatsInspectMessages[mIdx];
                const rmMsgBtn = perms.canModerateChats
                  ? el("button", { type: "button", className: "btn btn-danger btn-sm" }, [
                      iconEl("trash", "icon-sm icon-danger"),
                      "Remove Message",
                    ])
                  : null;
                if (rmMsgBtn) {
                  rmMsgBtn.addEventListener("click", function () {
                    state.chatsGroupAction = {
                      type: "remove_msg",
                      slug: g.slug,
                      targetId: msg.event_id,
                      label: "Remove Message from " + g.name,
                    };
                    state.chatsGroupActionReason = "";
                    render();
                  });
                }

                const msgRow = el("div", { className: "group-msg-row" }, [
                  el("div", { className: "merchant-head" }, [
                    el("div", { className: "merchant-meta" }, [
                      renderIdentityLockup({
                        pubkey: msg.pubkey,
                        displayName: msg.author_display_name,
                        handle: msg.author_handle,
                        avatarSha256: msg.author_avatar_sha256,
                        size: "sm",
                      }),
                      msg.image_url
                        ? el("span", { className: "pill pill-neutral", text: "Image attachment" })
                        : null,
                    ]),
                    el("span", {
                      className: "field-hint",
                      title: "Message ID: " + msg.event_id,
                      text: formatUnixTime(msg.created_at),
                    }),
                  ]),
                  el("div", { className: "feed-body-text feed-body-text-flush", text: msg.content || "(empty message)" }),
                  rmMsgBtn ? el("div", { className: "btn-row" }, [rmMsgBtn]) : null,
                ]);

                if (
                  state.chatsGroupAction &&
                  state.chatsGroupAction.type === "remove_msg" &&
                  state.chatsGroupAction.targetId === msg.event_id
                ) {
                  msgRow.appendChild(renderChatsReasonDrawer(state.chatsGroupAction, executeChatsAction));
                }
                drawer.appendChild(msgRow);
              }
            }
            gCard.appendChild(drawer);
          }

          list.appendChild(gCard);
        }
        groupsCard.appendChild(list);
      }
      wrap.appendChild(groupsCard);

      return wrap;
    }

    // ==================== MAIN RENDER ====================

    function render() {
      if (state.view === "login") {
        destroyMapPickers();
        stopSignPollTimers();
        stopGovSignPollTimers();
        appRoot.replaceChildren(renderLoginView());
        return;
      }

      const perms = getPermissions();
      const shell = el("div", { className: "shell" });
      shell.appendChild(renderSidebar(perms));

      const mainCol = el("div", { className: "shell-main" });
      mainCol.appendChild(renderWorkspaceTopBar(perms));

      const isStudioWide = state.activeTab === "classroom" && state.classroomView === "studio";
      const main = el("main", { className: isStudioWide ? "main-content is-studio-wide" : "main-content" });

      if (state.activeTab === "home") {
        main.appendChild(renderHomeTab(perms));
      } else if (state.activeTab === "profile" && perms.canReadProfile) {
        main.appendChild(renderProfileTab(perms));
      } else if (state.activeTab === "townsquare" && perms.canReadTownsquare) {
        main.appendChild(renderTownsquareTab(perms));
      } else if (state.activeTab === "chats" && perms.canReadChats) {
        main.appendChild(renderChatsTab(perms));
      } else if (state.activeTab === "map") {
        main.appendChild(renderMapTab(perms));
      } else if (state.activeTab === "merchants") {
        main.appendChild(renderMerchantsTab(perms));
      } else if (state.activeTab === "classroom" && perms.canReadClassroom) {
        main.appendChild(renderClassroomTab(perms));
      } else if ((state.activeTab === "users" || state.activeTab === "members") && perms.canViewMembers) {
        main.appendChild(renderUsersTab(perms));
      } else if (state.activeTab === "invites" && perms.canViewInvites) {
        main.appendChild(renderInvitesTab(perms));
      } else if (state.activeTab === "admins" && perms.canViewMembers) {
        main.appendChild(renderAdminsTab(perms));
      } else if (state.activeTab === "audit" && perms.canViewAudit) {
        main.appendChild(renderAuditTab());
      } else if (PLANNED_MODULES[state.activeTab]) {
        main.appendChild(renderPlannedTab(state.activeTab));
      } else {
        main.appendChild(renderHomeTab(perms));
      }

      mainCol.appendChild(main);
      shell.appendChild(mainCol);

      const inspectorDrawer = renderMerchantInspectorDrawer(perms);
      if (inspectorDrawer) shell.appendChild(inspectorDrawer);

      const shopModal = renderShopInviteModal(perms);
      if (shopModal) shell.appendChild(shopModal);

      const groupModal = renderCreateGroupModal(perms);
      if (groupModal) shell.appendChild(groupModal);

      appRoot.replaceChildren(shell);

      const nextDialogKey = shopModal
        ? "shopInvite"
        : groupModal
          ? "createGroup"
          : inspectorDrawer
            ? "merchantDrawer:" + String(state.merchantDrawer ? state.merchantDrawer.kind : "")
            : null;
      if (nextDialogKey && nextDialogKey !== state.activeDialogKey) {
        state.activeDialogKey = nextDialogKey;
        window.setTimeout(function () {
          const surface = getActiveDialogSurface();
          if (surface && !surface.contains(document.activeElement) && typeof surface.focus === "function") {
            surface.focus();
          }
        }, 0);
      } else if (!nextDialogKey) {
        state.activeDialogKey = null;
      }
    }

    // Initial boot: render Login screen & start Workshop QR challenge
    render();
    startQrChallenge();
  }

  root.KijijiAdminNormalizers = Object.freeze({
    INVITE_ROLES,
    CLASSROOM_ROLES,
    CLASSROOM_QUIZ_MAX_QUESTIONS,
    COURSE_COVER_PRESETS,
    NOTION_BLOCK_TYPES,
    DEFAULT_MARKET_CATEGORIES,
    MARKET_CATEGORIES_MIN,
    MARKET_CATEGORIES_MAX,
    AVATAR_CACHE_MAX_ENTRIES,
    AVATAR_FAILED_MAX_ENTRIES,
    AVATAR_MONOGRAM_PALETTES,
    hasMemberStorefront,
    normalizeAdminMe,
    normalizeAuditEntry,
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
    normalizeCommunityProfile,
    normalizeGovernanceSignRequest,
    normalizeAdminTownsquare,
    normalizeAdminChats,
    normalizeGroupMessage,
    pickAvatarMonogramPalette,
    resolveIdentityDisplayName,
    computeWallClockSecondsLeft,
    createVolatileAvatarCache,
    formatAuditActionLabel,
    extractOsmSyncCounts,
    buildMapPins,
    slugifyClassroomId,
    isValidClassroomSlug,
    detectRawHtmlOrScript,
    hasForbiddenControlOrBidi,
    containsGpsPattern,
    validateSingleMarketCategory,
    validateMarketCategories,
    sha256HexSync,
    computeCreatorSlugTag,
    normalizeGroupSlugPrefix,
    isValidMemberGroupSlug,
    buildOfficialGroupSlugPreview,
    buildAnnouncementEventDraft,
    buildOfficialGroupEventDraft,
    filterGovernanceSignRequestsForTab,
    parseSafeMarkdownBlocks,
    renderSafeMarkdownPreview,
    sanitizeImportedMarkdown,
    markdownToNotionBlocks,
    notionBlocksToMarkdown,
    parseMarkdownImport,
    resolveCourseCover,
    buildQuizSchemaV1,
    buildCourseEventDraft,
    buildLessonEventDraft,
    parseBlossomCoverUrl,
    isValidBlossomCoverUrl,
    extractBlossomCoverSha256,
    isSafeImageDataUrl,
    isSafeDisplayCoverSrc,
    pubkeyHexToNpub,
    formatNpubShort,
    formatRelayHost,
    computeProfileInitials,
  });

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initAdminApp);
    } else {
      initAdminApp();
    }
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
