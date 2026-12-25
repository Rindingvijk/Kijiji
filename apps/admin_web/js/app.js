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

  function initAdminApp() {
    const appRoot = document.getElementById("app-root");
    const toastStack = document.getElementById("toast-stack");
    if (!appRoot) return;

    const state = {
      view: "login", // "login" | "dashboard"
      activeTab: "map", // "map" | "merchants" | "members" | "audit"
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

    function destroyMapPickers() {
      if (state.mainMapPicker) {
        state.mainMapPicker.destroy();
        state.mainMapPicker = null;
      }
      if (state.miniMapPicker) {
        state.miniMapPicker.destroy();
        state.miniMapPicker = null;
      }
    }

    function clearDashboardVolatileData() {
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
      return {
        roles,
        isOwner,
        isBoardAdmin,
        isModerator,
        isEducator,
        canWriteMap: caps ? Boolean(caps.map_write) : isOwner || isBoardAdmin,
        canWriteMerchants: caps ? Boolean(caps.merchants_write) : isOwner || isBoardAdmin,
        canViewMembers: caps ? Boolean(caps.members_read) : isOwner || isBoardAdmin || isModerator,
        canManageRoles: caps ? Boolean(caps.members_manage_roles) : isOwner || isBoardAdmin,
        canViewInvites: caps ? Boolean(caps.invites_read) : isOwner || isBoardAdmin || isModerator,
        canManageInvites: caps ? Boolean(caps.invites_write) : isOwner || isBoardAdmin,
        canBanNonStewards: caps ? Boolean(caps.members_ban) : isOwner || isBoardAdmin || isModerator,
        canViewAudit: caps ? Boolean(caps.audit_log_read) : isOwner || isBoardAdmin || isModerator,
      };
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
      await loadTabData("map");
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

    async function loadMapAndMerchants() {
      const [cfgRes, merchRes] = await Promise.allSettled([api.getMapConfig(), api.getMerchants()]);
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
      const tabs = [
        { id: "map", label: "Map & Location", icon: "map", visible: true },
        { id: "merchants", label: "Merchants", icon: "market-stall", visible: true },
        { id: "members", label: "Members & Invites", icon: "people", visible: perms.canViewMembers },
        { id: "audit", label: "Audit Log", icon: "history", visible: perms.canViewAudit },
      ];

      const inner = el("div", { className: "nav-bar-inner", role: "tablist" });
      for (let i = 0; i < tabs.length; i += 1) {
        const t = tabs[i];
        if (!t.visible) continue;
        const active = state.activeTab === t.id;
        const btn = el(
          "button",
          {
            type: "button",
            role: "tab",
            "aria-selected": active ? "true" : "false",
            className: active ? "nav-tab is-active" : "nav-tab",
          },
          [iconEl(t.icon, "icon-sm"), t.label],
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

    function renderMerchantsTab(perms) {
      const wrap = el("div", { className: "stack-lg" });

      if (!perms.canWriteMerchants) {
        wrap.appendChild(
          el("div", { className: "banner banner-info" }, [
            iconEl("shield", "icon-sm"),
            el("span", {
              text: "Read-only view. Only Owner or Board Admin roles can add, edit, link, or remove merchant pins.",
            }),
          ]),
        );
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
                const linkBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm" }, [
                  iconEl("link", "icon-sm"),
                  "Link to Kijiji Merchant",
                ]);
                linkBtn.addEventListener("click", function () {
                  state.linkingOsmId = m.osm_node_id;
                  state.linkingPubkey = verifiedMembers.length > 0 ? verifiedMembers[0].pubkey : "";
                  render();
                });
                card.appendChild(el("div", { className: "btn-row" }, [linkBtn]));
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

          // Inline Ban/Unban Row
          if (state.banningPubkey === m.pubkey) {
            const targetBanned = !m.is_banned;
            const reasonInput = el("input", {
              className: "input",
              type: "text",
              maxlength: "160",
              placeholder: targetBanned
                ? "Reason for banning member (recorded in audit log)"
                : "Reason for unbanning member (recorded in audit log)",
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

    // ==================== MAIN RENDER ====================

    function render() {
      if (state.view === "login") {
        destroyMapPickers();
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
      } else if (state.activeTab === "members" && perms.canViewMembers) {
        main.appendChild(renderMembersTab(perms));
      } else if (state.activeTab === "audit" && perms.canViewAudit) {
        main.appendChild(renderAuditTab());
      } else {
        main.appendChild(renderMapTab(perms));
      }

      shell.appendChild(main);
      appRoot.replaceChildren(shell);
    }

    // Initial boot: render Login screen & start Workshop QR challenge
    render();
    startQrChallenge();
  }

  root.KijijiAdminNormalizers = Object.freeze({
    INVITE_ROLES,
    normalizeMapConfig,
    normalizeVerifiedMerchant,
    normalizeOsmMerchant,
    normalizeMerchantsResponse,
    normalizeMember,
    normalizeInvite,
    extractOsmSyncCounts,
    buildMapPins,
  });

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initAdminApp);
    } else {
      initAdminApp();
    }
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
