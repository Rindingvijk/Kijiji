(function (root) {
  "use strict";

  const HEX64_RE = /^[0-9a-f]{64}$/;
  const HEX128_RE = /^[0-9a-f]{128}$/;
  const CLAIM_ID_RE = /^mcl_[0-9a-f]{24}$/;
  const SIGN_REQ_ID_RE = /^srq_[0-9a-f]{24}$/;
  const GOV_SIGN_REQ_ID_RE = /^gsq_[0-9a-f]{24}$/;
  const LANGUAGE_TAG_RE = /^[a-zA-Z0-9-]{2,16}$/;
  const CURRENCY_CODE_RE = /^[A-Z]{3,4}$/;
  const MEMBER_GROUP_SUFFIX_RE = /^[a-z0-9][a-z0-9-]*$/;
  const ALLOWED_COVER_MIMES = new Set(["image/jpeg", "image/png", "image/webp"]);
  const MAX_COVER_BYTES = 2 * 1024 * 1024;
  const ALLOWED_CLASSROOM_IMAGE_MIMES = new Set(["image/jpeg", "image/png", "image/webp"]);
  const ALLOWED_CLASSROOM_AUDIO_MIMES = new Set(["audio/mpeg", "audio/ogg", "audio/mp4"]);
  const MAX_CLASSROOM_IMAGE_BYTES = 5 * 1024 * 1024;
  const MAX_CLASSROOM_AUDIO_BYTES = 15 * 1024 * 1024;
  const BLOSSOM_COVER_URL_RE =
    /^https:\/\/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)\/blossom\/([0-9a-f]{64})$/;
  const SAFE_IMAGE_DATA_URL_RE = /^data:image\/(?:jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/;

  class AdminApiError extends Error {
    constructor(message, status, code) {
      super(message);
      this.name = "AdminApiError";
      this.status = status || 0;
      this.code = code || "UNKNOWN_ERROR";
    }
  }

  function assertHex64(raw, fieldLabel) {
    if (typeof raw !== "string") {
      throw new AdminApiError(fieldLabel + " must be a 64-character hex string", 400, "INVALID_HEX64");
    }
    const clean = raw.trim().toLowerCase();
    if (!HEX64_RE.test(clean)) {
      throw new AdminApiError(fieldLabel + " must be a 64-character hex string", 400, "INVALID_HEX64");
    }
    return clean;
  }

  function assertStrictLowerHex64(raw, fieldLabel) {
    if (typeof raw !== "string" || !HEX64_RE.test(raw)) {
      throw new AdminApiError(fieldLabel + " must be a 64-character lowercase hex string", 400, "INVALID_HEX64");
    }
    return raw;
  }

  function normalizeCoverMime(rawMime) {
    if (typeof rawMime !== "string") return "";
    return rawMime.split(";")[0].trim().toLowerCase();
  }

  function normalizeClassroomMediaMime(rawMime, fileName) {
    const base = normalizeCoverMime(rawMime);
    if (base === "audio/x-m4a" || base === "audio/m4a") return "audio/mp4";
    if (base === "application/ogg") return "audio/ogg";
    if (base !== "") return base;
    if (typeof fileName === "string") {
      const lower = fileName.trim().toLowerCase();
      if (lower.endsWith(".mp3")) return "audio/mpeg";
      if (lower.endsWith(".ogg")) return "audio/ogg";
      if (lower.endsWith(".m4a")) return "audio/mp4";
    }
    return "";
  }

  function isSafeImageDataUrl(value) {
    return typeof value === "string" && SAFE_IMAGE_DATA_URL_RE.test(value);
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

  async function readFileArrayBuffer(file) {
    if (typeof file.arrayBuffer === "function") {
      const ab = await file.arrayBuffer();
      return ArrayBuffer.isView(ab)
        ? new Uint8Array(ab.buffer, ab.byteOffset, ab.byteLength)
        : new Uint8Array(ab);
    }
    if (typeof root.FileReader === "function") {
      return new Promise((resolve, reject) => {
        const reader = new root.FileReader();
        reader.onload = function () {
          const res = reader.result;
          if (res && typeof res.byteLength === "number") {
            resolve(
              ArrayBuffer.isView(res)
                ? new Uint8Array(res.buffer, res.byteOffset, res.byteLength)
                : new Uint8Array(res),
            );
          } else {
            reject(new AdminApiError("Could not read cover image bytes", 400, "INVALID_COVER_FILE"));
          }
        };
        reader.onerror = function () {
          reject(new AdminApiError("Could not read cover image bytes", 400, "INVALID_COVER_FILE"));
        };
        reader.readAsArrayBuffer(file);
      });
    }
    throw new AdminApiError("Cover image file cannot be read in this browser", 400, "INVALID_COVER_FILE");
  }

  function readBlobAsSafeImageDataUrl(blob) {
    if (!blob || typeof blob !== "object") {
      return Promise.reject(new AdminApiError("Cover image data is required", 400, "INVALID_COVER_FILE"));
    }
    if (typeof blob.type === "string" && blob.type.trim() !== "") {
      const mime = normalizeCoverMime(blob.type);
      if (!ALLOWED_COVER_MIMES.has(mime)) {
        return Promise.reject(
          new AdminApiError(
            "Only JPEG, PNG, or WebP images are allowed for course covers",
            415,
            "INVALID_COVER_MIME",
          ),
        );
      }
    }
    if (typeof root.FileReader !== "function") {
      return Promise.reject(
        new AdminApiError("FileReader is unavailable in this browser", 500, "FILEREADER_UNAVAILABLE"),
      );
    }
    return new Promise((resolve, reject) => {
      const reader = new root.FileReader();
      reader.onload = function () {
        const dataUrl = typeof reader.result === "string" ? reader.result : "";
        if (!isSafeImageDataUrl(dataUrl)) {
          reject(
            new AdminApiError(
              "Cover preview failed strict JPEG/PNG/WebP data URL check",
              415,
              "INVALID_COVER_DATA_URL",
            ),
          );
          return;
        }
        resolve(dataUrl);
      };
      reader.onerror = function () {
        reject(new AdminApiError("Could not decode cover image preview", 400, "COVER_READ_FAILED"));
      };
      reader.readAsDataURL(blob);
    });
  }

  function assertClaimId(raw) {
    if (typeof raw !== "string") {
      throw new AdminApiError("claim_id must match mcl_<24 lowercase hex>", 400, "INVALID_CLAIM_ID");
    }
    const clean = raw.trim().toLowerCase();
    if (!CLAIM_ID_RE.test(clean)) {
      throw new AdminApiError("claim_id must match mcl_<24 lowercase hex>", 400, "INVALID_CLAIM_ID");
    }
    return clean;
  }

  function assertSignRequestId(raw) {
    if (typeof raw !== "string") {
      throw new AdminApiError("req_id must match srq_<24 lowercase hex>", 400, "INVALID_SIGN_REQUEST_ID");
    }
    const clean = raw.trim().toLowerCase();
    if (!SIGN_REQ_ID_RE.test(clean)) {
      throw new AdminApiError("req_id must match srq_<24 lowercase hex>", 400, "INVALID_SIGN_REQUEST_ID");
    }
    return clean;
  }

  function assertGovernanceSignRequestId(raw) {
    if (typeof raw !== "string") {
      throw new AdminApiError("req_id must match gsq_<24 lowercase hex>", 400, "INVALID_GOV_SIGN_REQUEST_ID");
    }
    const clean = raw.trim().toLowerCase();
    if (!GOV_SIGN_REQ_ID_RE.test(clean)) {
      throw new AdminApiError("req_id must match gsq_<24 lowercase hex>", 400, "INVALID_GOV_SIGN_REQUEST_ID");
    }
    return clean;
  }

  function assertMemberGroupSlug(raw) {
    if (typeof raw !== "string") {
      throw new AdminApiError("Group slug must match group-<2..32 lowercase chars>", 400, "INVALID_GROUP_SLUG");
    }
    const clean = raw.trim().toLowerCase();
    if (clean.startsWith("#") || clean.length < 8 || clean.length > 38 || !clean.startsWith("group-")) {
      throw new AdminApiError("Group slug must match group-<2..32 lowercase chars>", 400, "INVALID_GROUP_SLUG");
    }
    const suffix = clean.slice(6);
    if (
      suffix.length < 2 ||
      suffix.length > 32 ||
      suffix.includes("--") ||
      suffix.endsWith("-") ||
      !MEMBER_GROUP_SUFFIX_RE.test(suffix)
    ) {
      throw new AdminApiError("Group slug must match group-<2..32 lowercase chars>", 400, "INVALID_GROUP_SLUG");
    }
    return clean;
  }

  function assertModerationReason(raw, fieldLabel) {
    const clean = String(raw || "").trim();
    if (!clean || clean.length > 128) {
      throw new AdminApiError(
        (fieldLabel || "Moderation reason") + " is required (1 to 128 characters)",
        400,
        "INVALID_REASON",
      );
    }
    return clean;
  }

  function assertGovernanceKind(rawKind) {
    const k = Math.trunc(Number(rawKind));
    if (k !== 1 && k !== 30078) {
      throw new AdminApiError(
        "Governance event kind must be 1 (announcement) or 30078 (community group)",
        400,
        "INVALID_GOVERNANCE_KIND",
      );
    }
    return k;
  }

  function sanitizeSignedEventOfKind(rawEvent, expectedKind, invalidKindCode, invalidKindMsg) {
    if (!rawEvent || typeof rawEvent !== "object") {
      throw new AdminApiError("Signed Nostr event object is required", 400, "INVALID_SIGNED_EVENT");
    }
    const id = assertHex64(rawEvent.id, "event.id");
    const pubkey = assertHex64(rawEvent.pubkey, "event.pubkey");
    const sig = typeof rawEvent.sig === "string" ? rawEvent.sig.trim().toLowerCase() : "";
    if (!HEX128_RE.test(sig)) {
      throw new AdminApiError("event.sig must be a 128-character hex Schnorr signature", 400, "INVALID_SIGNED_EVENT");
    }
    const kind = Math.trunc(Number(rawEvent.kind));
    if (kind !== expectedKind) {
      throw new AdminApiError(invalidKindMsg, 400, invalidKindCode);
    }
    const createdAt = Math.trunc(Number(rawEvent.created_at));
    if (!Number.isFinite(createdAt) || createdAt <= 0) {
      throw new AdminApiError("event.created_at must be a positive Unix timestamp", 400, "INVALID_SIGNED_EVENT");
    }
    const tags = normalizeEventTags(rawEvent.tags);
    const content = typeof rawEvent.content === "string" ? rawEvent.content : String(rawEvent.content ?? "");
    return { id, pubkey, created_at: createdAt, kind, tags, content, sig };
  }

  function validateOptionalBlossomUrl(rawUrl, fieldLabel) {
    if (rawUrl === null || rawUrl === undefined) return null;
    if (typeof rawUrl !== "string") {
      throw new AdminApiError(fieldLabel + " must be a canonical Blossom HTTPS URL or null", 400, "BLOSSOM_ORIGIN_INSECURE");
    }
    const trimmed = rawUrl.trim();
    if (!trimmed) return null;
    const parsed = parseBlossomCoverUrl(trimmed);
    if (!parsed) {
      throw new AdminApiError(fieldLabel + " must be a canonical Blossom HTTPS URL (/blossom/<64-hex>)", 400, "BLOSSOM_ORIGIN_INSECURE");
    }
    return parsed.url;
  }

  function validateMarketCategoriesPayload(rawCategories) {
    if (!Array.isArray(rawCategories) || rawCategories.length < 1 || rawCategories.length > 20) {
      throw new AdminApiError("market_categories must contain 1 to 20 unique categories", 400, "INVALID_MARKET_CATEGORIES");
    }
    const out = [];
    const seen = new Set();
    for (let i = 0; i < rawCategories.length; i += 1) {
      if (typeof rawCategories[i] !== "string") {
        throw new AdminApiError("Each market category must be a string", 400, "INVALID_MARKET_CATEGORIES");
      }
      const trimmed = rawCategories[i].trim();
      const charCount = Array.from(trimmed).length;
      if (charCount < 2 || charCount > 32) {
        throw new AdminApiError("Each market category must be 2 to 32 characters", 400, "INVALID_MARKET_CATEGORIES");
      }
      const key = trimmed.toLowerCase();
      if (seen.has(key)) {
        throw new AdminApiError("Duplicate market category is not allowed: " + trimmed, 400, "INVALID_MARKET_CATEGORIES");
      }
      seen.add(key);
      out.push(trimmed);
    }
    return out;
  }

  function assertCoordsE5(latE5, lonE5) {
    if (
      latE5 === null ||
      latE5 === undefined ||
      latE5 === "" ||
      typeof latE5 === "boolean" ||
      lonE5 === null ||
      lonE5 === undefined ||
      lonE5 === "" ||
      typeof lonE5 === "boolean"
    ) {
      throw new AdminApiError("Shop coordinates (e5) must be finite integers", 400, "INVALID_COORDINATES");
    }
    const lat = Math.round(Number(latE5));
    const lon = Math.round(Number(lonE5));
    if (!Number.isFinite(lat) || lat < -8505110 || lat > 8505110) {
      throw new AdminApiError("Shop latitude_e5 must be between -8505110 and 8505110", 400, "INVALID_COORDINATES");
    }
    if (!Number.isFinite(lon) || lon < -18000000 || lon > 18000000) {
      throw new AdminApiError("Shop longitude_e5 must be between -18000000 and 18000000", 400, "INVALID_COORDINATES");
    }
    return { lat_e5: lat, lon_e5: lon };
  }

  function normalizeEventTags(rawTags) {
    if (!Array.isArray(rawTags)) {
      throw new AdminApiError("Event tags must be an array of string arrays", 400, "INVALID_EVENT_TAGS");
    }
    return rawTags.map((row) => {
      if (!Array.isArray(row)) {
        throw new AdminApiError("Each Nostr tag must be an array of strings", 400, "INVALID_EVENT_TAGS");
      }
      return row.map((v) => String(v));
    });
  }

  function assertClassroomKind(rawKind) {
    const k = Math.trunc(Number(rawKind));
    if (k !== 30004 && k !== 30023) {
      throw new AdminApiError("Classroom event kind must be 30004 (course) or 30023 (lesson)", 400, "INVALID_CLASSROOM_KIND");
    }
    return k;
  }

  function assertClassroomSignKind(rawKind) {
    const k = Math.trunc(Number(rawKind));
    if (k !== 30004 && k !== 30023 && k !== 5) {
      throw new AdminApiError(
        "Classroom sign request kind must be 30004 (course), 30023 (lesson), or 5 (permanent delete)",
        400,
        "INVALID_CLASSROOM_KIND",
      );
    }
    return k;
  }

  function sanitizeSignedClassroomDeleteEvent(rawEvent) {
    return sanitizeSignedEventOfKind(
      rawEvent,
      5,
      "INVALID_CLASSROOM_DELETE_KIND",
      "Classroom delete event kind must be 5",
    );
  }

  function sanitizeSignedClassroomEvent(rawEvent) {
    if (!rawEvent || typeof rawEvent !== "object") {
      throw new AdminApiError("Signed Nostr event object is required", 400, "INVALID_SIGNED_EVENT");
    }
    const id = assertHex64(rawEvent.id, "event.id");
    const pubkey = assertHex64(rawEvent.pubkey, "event.pubkey");
    const sig = typeof rawEvent.sig === "string" ? rawEvent.sig.trim().toLowerCase() : "";
    if (!HEX128_RE.test(sig)) {
      throw new AdminApiError("event.sig must be a 128-character hex Schnorr signature", 400, "INVALID_SIGNED_EVENT");
    }
    const kind = assertClassroomKind(rawEvent.kind);
    const createdAt = Math.trunc(Number(rawEvent.created_at));
    if (!Number.isFinite(createdAt) || createdAt <= 0) {
      throw new AdminApiError("event.created_at must be a positive Unix timestamp", 400, "INVALID_SIGNED_EVENT");
    }
    const tags = normalizeEventTags(rawEvent.tags);
    const content = typeof rawEvent.content === "string" ? rawEvent.content : String(rawEvent.content ?? "");
    return { id, pubkey, created_at: createdAt, kind, tags, content, sig };
  }

  function bytesToBase64(bytes) {
    let binary = "";
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      const slice = bytes.subarray(i, i + chunkSize);
      binary += String.fromCharCode.apply(null, slice);
    }
    return root.btoa(binary);
  }

  async function sha256BytesHex(bytes) {
    const view = ArrayBuffer.isView(bytes)
      ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
      : new Uint8Array(bytes);
    const digest = await root.crypto.subtle.digest("SHA-256", view);
    const out = new Uint8Array(digest);
    let hex = "";
    for (let i = 0; i < out.length; i += 1) {
      hex += out[i].toString(16).padStart(2, "0");
    }
    return hex;
  }

  async function sha256Hex(text) {
    return sha256BytesHex(new TextEncoder().encode(text));
  }

  function hasNip07Extension() {
    return Boolean(root.nostr && typeof root.nostr.signEvent === "function");
  }

  async function signNostrEventNip07(unsignedEvent) {
    if (!hasNip07Extension()) {
      throw new AdminApiError(
        "No Nostr browser extension detected. Use Send to Kijiji Phone or install a NIP-07 extension.",
        0,
        "NO_NIP07_EXTENSION",
      );
    }
    if (!unsignedEvent || typeof unsignedEvent !== "object") {
      throw new AdminApiError("Unsigned Nostr event object is required", 400, "INVALID_UNSIGNED_EVENT");
    }
    const kind = Math.trunc(Number(unsignedEvent.kind));
    if (!Number.isFinite(kind) || kind < 0) {
      throw new AdminApiError("Unsigned Nostr event must specify a valid kind", 400, "INVALID_UNSIGNED_EVENT");
    }
    const rawTs = Number(unsignedEvent.created_at);
    const created_at =
      Number.isFinite(rawTs) && rawTs > 0 ? Math.trunc(rawTs) : Math.floor(Date.now() / 1000);
    const tags = normalizeEventTags(unsignedEvent.tags || []);
    const content = typeof unsignedEvent.content === "string" ? unsignedEvent.content : String(unsignedEvent.content ?? "");

    const signed = await root.nostr.signEvent({ kind, created_at, tags, content });
    if (!signed || typeof signed !== "object" || typeof signed.sig !== "string" || typeof signed.id !== "string") {
      throw new AdminApiError("Nostr extension did not return a signed event", 0, "NIP07_SIGN_FAILED");
    }
    return {
      id: assertHex64(signed.id, "signed.id"),
      pubkey: assertHex64(signed.pubkey, "signed.pubkey"),
      created_at: Math.trunc(Number(signed.created_at || created_at)),
      kind: Math.trunc(Number(signed.kind ?? kind)),
      tags: normalizeEventTags(signed.tags || tags),
      content: typeof signed.content === "string" ? signed.content : content,
      sig: String(signed.sig).trim().toLowerCase(),
    };
  }

  async function signNip98Header(method, apiPath, bodyPayload) {
    if (!hasNip07Extension()) {
      throw new AdminApiError(
        "No Nostr browser extension detected. Install a NIP-07 extension or scan the QR code with your Kijiji app.",
        0,
        "NO_NIP07_EXTENSION",
      );
    }
    const fullUrl = new URL(apiPath, root.location.origin).toString();
    const upperMethod = String(method || "POST").toUpperCase();
    const tags = [
      ["u", fullUrl],
      ["method", upperMethod],
    ];
    if (typeof bodyPayload === "string" && bodyPayload.length > 0) {
      const bodySha = await sha256Hex(bodyPayload);
      tags.push(["payload", bodySha]);
    } else if (
      bodyPayload &&
      typeof bodyPayload === "object" &&
      typeof bodyPayload.byteLength === "number" &&
      bodyPayload.byteLength > 0
    ) {
      const bodySha = await sha256BytesHex(bodyPayload);
      tags.push(["payload", bodySha]);
    }
    const unsignedEvent = {
      kind: 27235,
      created_at: Math.floor(Date.now() / 1000),
      tags,
      content: "",
    };
    const signedEvent = await root.nostr.signEvent(unsignedEvent);
    if (!signedEvent || typeof signedEvent !== "object" || typeof signedEvent.sig !== "string") {
      throw new AdminApiError("Nostr extension did not return a signed NIP-98 event", 0, "NIP98_SIGN_FAILED");
    }
    const jsonBytes = new TextEncoder().encode(JSON.stringify(signedEvent));
    return "Nostr " + bytesToBase64(jsonBytes);
  }

  function createAdminApi(options) {
    const opts = options || {};
    const onSessionExpired = typeof opts.onSessionExpired === "function" ? opts.onSessionExpired : null;

    // Strictly volatile RAM state — cleared on Sign Out, expiry, and pagehide
    let sessionToken = null;
    let csrfToken = null;
    let authMethod = null;
    let expiresAtUnix = 0;

    function setVolatileSession(data) {
      sessionToken = typeof data.session_token === "string" && data.session_token ? data.session_token : null;
      csrfToken = typeof data.csrf_token === "string" && data.csrf_token ? data.csrf_token : null;
      authMethod = typeof data.auth_method === "string" && data.auth_method ? data.auth_method : "qr_app";
      expiresAtUnix = typeof data.expires_at_unix === "number" ? data.expires_at_unix : 0;
    }

    function wipeSession() {
      sessionToken = null;
      csrfToken = null;
      authMethod = null;
      expiresAtUnix = 0;
    }

    function handleUnauthorizedExpiry(errMsg) {
      const hadSession = Boolean(sessionToken);
      wipeSession();
      if (hadSession && typeof onSessionExpired === "function") {
        onSessionExpired(String(errMsg));
      }
    }

    if (typeof root.addEventListener === "function") {
      root.addEventListener("pagehide", wipeSession);
    }

    async function parseJsonSafe(response) {
      const text = await response.text();
      if (!text) return null;
      try {
        return JSON.parse(text);
      } catch {
        return { message: text };
      }
    }

    async function request(method, apiPath, bodyObj, reqOpts) {
      const upper = method.toUpperCase();
      const cfg = reqOpts || {};
      const isMutating = upper !== "GET" && upper !== "HEAD";

      if (isMutating && apiPath.includes("?")) {
        throw new AdminApiError("Mutating admin endpoints must not contain query parameters", 400, "FORBIDDEN_QUERY");
      }

      const headers = {
        Accept: "application/json",
      };

      let bodyText = "";
      if (bodyObj !== undefined && bodyObj !== null) {
        bodyText = JSON.stringify(bodyObj);
        headers["Content-Type"] = "application/json";
      }

      if (cfg.customAuthHeader) {
        headers.Authorization = cfg.customAuthHeader;
      } else if (!cfg.unauthenticated) {
        if (!cfg.forceBearerCsrf && isMutating && authMethod === "nip07" && hasNip07Extension()) {
          headers.Authorization = await signNip98Header(upper, apiPath, bodyText);
          if (csrfToken) {
            headers["X-Kijiji-Csrf"] = csrfToken;
          }
        } else {
          if (sessionToken) {
            headers.Authorization = "Bearer " + sessionToken;
          }
          if (isMutating && csrfToken) {
            headers["X-Kijiji-Csrf"] = csrfToken;
          }
        }
      }

      const fetchOpts = {
        method: upper,
        headers,
        cache: "no-store",
        credentials: "same-origin",
        referrerPolicy: "no-referrer",
      };
      if (isMutating && bodyText.length > 0) {
        fetchOpts.body = bodyText;
      }

      let response;
      try {
        response = await root.fetch(apiPath, fetchOpts);
      } catch (err) {
        throw new AdminApiError(
          "Could not reach community relay server. Check your connection and try again.",
          0,
          "NETWORK_ERROR",
        );
      }

      const data = await parseJsonSafe(response);
      if (!response.ok) {
        const errCode = (data && (data.error || data.code)) || "HTTP_" + String(response.status);
        const errMsg =
          (data && (data.message || data.detail || data.error)) ||
          "Request failed with status " + String(response.status);
        if (response.status === 401 && !cfg.unauthenticated && !cfg.suppressExpiryHook) {
          handleUnauthorizedExpiry(errMsg);
        }
        throw new AdminApiError(String(errMsg), response.status, String(errCode));
      }

      return data;
    }

    async function uploadBlossomImageBinary(apiPath, file, label) {
      const noun = label || "cover image";
      if (!file || typeof file !== "object") {
        throw new AdminApiError("Choose a JPEG, PNG, or WebP " + noun, 400, "INVALID_COVER_FILE");
      }
      const mime = normalizeCoverMime(file.type);
      if (!ALLOWED_COVER_MIMES.has(mime)) {
        throw new AdminApiError(
          "Image must be JPEG, PNG, or WebP (image/jpeg, image/png, or image/webp)",
          400,
          "INVALID_COVER_MIME",
        );
      }
      const declaredSize = Number(file.size);
      if (!Number.isFinite(declaredSize) || declaredSize <= 0) {
        throw new AdminApiError("Image file must not be empty", 400, "INVALID_COVER_SIZE");
      }
      if (declaredSize > MAX_COVER_BYTES) {
        throw new AdminApiError("Image must be 2 MB (2,097,152 bytes) or smaller", 413, "COVER_TOO_LARGE");
      }

      const bodyBytes = await readFileArrayBuffer(file);
      if (bodyBytes.byteLength <= 0) {
        throw new AdminApiError("Image file must not be empty", 400, "INVALID_COVER_SIZE");
      }
      if (bodyBytes.byteLength > MAX_COVER_BYTES) {
        throw new AdminApiError("Image must be 2 MB (2,097,152 bytes) or smaller", 413, "COVER_TOO_LARGE");
      }

      const headers = {
        Accept: "application/json",
        "Content-Type": mime,
      };

      if (authMethod === "nip07" && hasNip07Extension()) {
        headers.Authorization = await signNip98Header("POST", apiPath, bodyBytes);
        if (csrfToken) {
          headers["X-Kijiji-Csrf"] = csrfToken;
        }
      } else {
        if (sessionToken) {
          headers.Authorization = "Bearer " + sessionToken;
        }
        if (csrfToken) {
          headers["X-Kijiji-Csrf"] = csrfToken;
        }
      }

      let response;
      try {
        response = await root.fetch(apiPath, {
          method: "POST",
          headers,
          body: bodyBytes,
          cache: "no-store",
          credentials: "same-origin",
          referrerPolicy: "no-referrer",
        });
      } catch {
        throw new AdminApiError(
          "Could not reach community relay server to upload " + noun + ".",
          0,
          "NETWORK_ERROR",
        );
      }

      const data = await parseJsonSafe(response);
      if (!response.ok) {
        const errCode = (data && (data.error || data.code)) || "HTTP_" + String(response.status);
        const errMsg =
          (data && (data.message || data.detail || data.error)) ||
          "Image upload failed with status " + String(response.status);
        if (response.status === 401) {
          handleUnauthorizedExpiry(errMsg);
        }
        throw new AdminApiError(String(errMsg), response.status, String(errCode));
      }

      if (!data || typeof data !== "object") {
        throw new AdminApiError("Relay returned an invalid image upload response", 502, "INVALID_COVER_RESPONSE");
      }
      const sha256 = assertStrictLowerHex64(data.sha256, "image.sha256");
      const parsedUrl = parseBlossomCoverUrl(data.url);
      if (!parsedUrl || parsedUrl.sha256 !== sha256) {
        throw new AdminApiError(
          "Relay returned an invalid or mismatched Blossom image URL",
          502,
          "INVALID_COVER_URL",
        );
      }
      const respMime = normalizeCoverMime(data.mime);
      if (!ALLOWED_COVER_MIMES.has(respMime)) {
        throw new AdminApiError(
          "Relay returned an unsupported image MIME type",
          502,
          "INVALID_COVER_MIME",
        );
      }
      const sizeBytes = Math.trunc(Number(data.size_bytes));
      if (!Number.isFinite(sizeBytes) || sizeBytes <= 0 || sizeBytes > MAX_COVER_BYTES) {
        throw new AdminApiError(
          "Relay returned an invalid image size_bytes value",
          502,
          "INVALID_COVER_SIZE",
        );
      }

      return {
        sha256,
        url: parsedUrl.url,
        mime: respMime,
        size_bytes: sizeBytes,
      };
    }

    async function uploadClassroomMedia(file, mimeType) {
      if (!file || typeof file !== "object") {
        throw new AdminApiError("Choose a JPEG, PNG, WebP image or MP3, OGG, M4A audio file", 400, "INVALID_MEDIA_FILE");
      }
      const rawMime = typeof mimeType === "string" && mimeType.trim() !== "" ? mimeType : file.type;
      const mime = normalizeClassroomMediaMime(rawMime, file.name);
      const isImage = ALLOWED_CLASSROOM_IMAGE_MIMES.has(mime);
      const isAudio = ALLOWED_CLASSROOM_AUDIO_MIMES.has(mime);
      if (!isImage && !isAudio) {
        throw new AdminApiError(
          "Classroom media must be JPEG, PNG, WebP (images) or MP3, OGG, M4A (audio)",
          400,
          "INVALID_MEDIA_MIME",
        );
      }
      const maxBytes = isImage ? MAX_CLASSROOM_IMAGE_BYTES : MAX_CLASSROOM_AUDIO_BYTES;
      const limitLabel = isImage ? "5 MB (5,242,880 bytes)" : "15 MB (15,728,640 bytes)";
      const expectedMediaKind = isImage ? "image" : "audio";

      const declaredSize = Number(file.size);
      if (!Number.isFinite(declaredSize) || declaredSize <= 0) {
        throw new AdminApiError("Media file must not be empty", 400, "INVALID_MEDIA_SIZE");
      }
      if (declaredSize > maxBytes) {
        throw new AdminApiError("Classroom " + expectedMediaKind + " must be " + limitLabel + " or smaller", 413, "MEDIA_TOO_LARGE");
      }

      const bodyBytes = await readFileArrayBuffer(file);
      if (bodyBytes.byteLength <= 0) {
        throw new AdminApiError("Media file must not be empty", 400, "INVALID_MEDIA_SIZE");
      }
      if (bodyBytes.byteLength > maxBytes) {
        throw new AdminApiError("Classroom " + expectedMediaKind + " must be " + limitLabel + " or smaller", 413, "MEDIA_TOO_LARGE");
      }

      const apiPath = "/api/v1/admin/classroom/media-upload";
      const headers = {
        Accept: "application/json",
        "Content-Type": mime,
      };

      if (authMethod === "nip07" && hasNip07Extension()) {
        headers.Authorization = await signNip98Header("POST", apiPath, bodyBytes);
        if (csrfToken) {
          headers["X-Kijiji-Csrf"] = csrfToken;
        }
      } else {
        if (sessionToken) {
          headers.Authorization = "Bearer " + sessionToken;
        }
        if (csrfToken) {
          headers["X-Kijiji-Csrf"] = csrfToken;
        }
      }

      let response;
      try {
        response = await root.fetch(apiPath, {
          method: "POST",
          headers,
          body: bodyBytes,
          cache: "no-store",
          credentials: "same-origin",
          referrerPolicy: "no-referrer",
        });
      } catch {
        throw new AdminApiError(
          "Could not reach community relay server to upload classroom " + expectedMediaKind + ".",
          0,
          "NETWORK_ERROR",
        );
      }

      const data = await parseJsonSafe(response);
      if (!response.ok) {
        const errCode = (data && (data.error || data.code)) || "HTTP_" + String(response.status);
        const errMsg =
          (data && (data.message || data.detail || data.error)) ||
          "Classroom media upload failed with status " + String(response.status);
        if (response.status === 401) {
          handleUnauthorizedExpiry(errMsg);
        }
        throw new AdminApiError(String(errMsg), response.status, String(errCode));
      }

      if (!data || typeof data !== "object") {
        throw new AdminApiError("Relay returned an invalid media upload response", 502, "INVALID_MEDIA_RESPONSE");
      }
      const sha256 = assertStrictLowerHex64(data.sha256, "media.sha256");
      const parsedUrl = parseBlossomCoverUrl(data.url);
      if (!parsedUrl || parsedUrl.sha256 !== sha256) {
        throw new AdminApiError("Relay returned an invalid or mismatched Blossom media URL", 502, "INVALID_MEDIA_URL");
      }
      const respMime = normalizeCoverMime(data.mime);
      const validRespMime = isImage
        ? ALLOWED_CLASSROOM_IMAGE_MIMES.has(respMime)
        : ALLOWED_CLASSROOM_AUDIO_MIMES.has(respMime);
      if (!validRespMime) {
        throw new AdminApiError("Relay returned an unsupported media MIME type", 502, "INVALID_MEDIA_MIME");
      }
      const sizeBytes = Math.trunc(Number(data.size_bytes));
      if (!Number.isFinite(sizeBytes) || sizeBytes <= 0 || sizeBytes > maxBytes) {
        throw new AdminApiError("Relay returned an invalid media size_bytes value", 502, "INVALID_MEDIA_SIZE");
      }
      const mediaKind =
        typeof data.media_kind === "string" && data.media_kind.trim() !== ""
          ? data.media_kind.trim().toLowerCase()
          : expectedMediaKind;
      if (mediaKind !== expectedMediaKind) {
        throw new AdminApiError("Relay returned mismatched media_kind value", 502, "INVALID_MEDIA_RESPONSE");
      }

      return {
        sha256,
        url: parsedUrl.url,
        mime: respMime,
        size_bytes: sizeBytes,
        media_kind: mediaKind,
      };
    }

    async function fetchAuthenticatedImageDataUrl(apiPath, maxBytesOpt) {
      const maxBytes =
        typeof maxBytesOpt === "number" && Number.isFinite(maxBytesOpt) && maxBytesOpt > 0
          ? Math.trunc(maxBytesOpt)
          : MAX_COVER_BYTES;
      const isClassroomMediaCap = maxBytes > MAX_COVER_BYTES;
      const tooLargeCode = isClassroomMediaCap ? "MEDIA_TOO_LARGE" : "COVER_TOO_LARGE";
      const tooLargeMsg = isClassroomMediaCap
        ? "Classroom image exceeds 5 MB limit"
        : "Image exceeds 2 MB limit";
      const headers = {
        Accept: "image/*",
      };

      if (sessionToken) {
        headers.Authorization = "Bearer " + sessionToken;
      } else if (hasNip07Extension()) {
        headers.Authorization = await signNip98Header("GET", apiPath, "");
      }

      let response;
      try {
        response = await root.fetch(apiPath, {
          method: "GET",
          headers,
          cache: "no-store",
          credentials: "same-origin",
          referrerPolicy: "no-referrer",
        });
      } catch {
        throw new AdminApiError(
          "Could not reach community relay server to load image preview.",
          0,
          "NETWORK_ERROR",
        );
      }

      if (!response.ok) {
        const data = typeof response.text === "function" ? await parseJsonSafe(response) : null;
        const errCode = (data && (data.error || data.code)) || "HTTP_" + String(response.status);
        const errMsg =
          (data && (data.message || data.detail || data.error)) ||
          "Image fetch failed with status " + String(response.status);
        if (response.status === 401) {
          handleUnauthorizedExpiry(errMsg);
        }
        throw new AdminApiError(String(errMsg), response.status, String(errCode));
      }

      const headerContentType =
        response.headers && typeof response.headers.get === "function"
          ? response.headers.get("content-type")
          : null;
      if (headerContentType) {
        const ctMime = normalizeCoverMime(headerContentType);
        if (!ALLOWED_COVER_MIMES.has(ctMime)) {
          throw new AdminApiError(
            "Unsupported image MIME type: " + ctMime,
            415,
            "INVALID_COVER_MIME",
          );
        }
      }

      const headerLenRaw =
        response.headers && typeof response.headers.get === "function"
          ? response.headers.get("content-length")
          : null;
      if (headerLenRaw !== null && headerLenRaw !== undefined && String(headerLenRaw).trim() !== "") {
        const declaredLen = Number.parseInt(String(headerLenRaw).trim(), 10);
        if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
          throw new AdminApiError(tooLargeMsg, 413, tooLargeCode);
        }
      }

      if (typeof response.blob !== "function") {
        throw new AdminApiError("Invalid image response body", 502, "INVALID_COVER_RESPONSE");
      }
      const blob = await response.blob();
      if (!blob || typeof blob !== "object") {
        throw new AdminApiError("Relay returned empty image", 502, "INVALID_COVER_RESPONSE");
      }
      if (typeof blob.size === "number") {
        if (blob.size <= 0) {
          throw new AdminApiError("Relay returned empty image", 502, "INVALID_COVER_SIZE");
        }
        if (blob.size > maxBytes) {
          throw new AdminApiError(tooLargeMsg, 413, tooLargeCode);
        }
      }

      return readBlobAsSafeImageDataUrl(blob);
    }

    async function fetchClassroomMediaImageDataUrl(sha256) {
      const cleanSha = assertStrictLowerHex64(sha256, "media.sha256");
      return fetchAuthenticatedImageDataUrl(
        "/api/v1/admin/classroom/media/" + cleanSha,
        MAX_CLASSROOM_IMAGE_BYTES,
      );
    }

    async function fetchClassroomMediaAudioBuffer(sha256) {
      const cleanSha = assertStrictLowerHex64(sha256, "media.sha256");
      const apiPath = "/api/v1/admin/classroom/media/" + cleanSha;
      const headers = {
        Accept: "audio/mpeg, audio/ogg, audio/mp4",
      };

      if (sessionToken) {
        headers.Authorization = "Bearer " + sessionToken;
      } else if (hasNip07Extension()) {
        headers.Authorization = await signNip98Header("GET", apiPath, "");
      }

      let response;
      try {
        response = await root.fetch(apiPath, {
          method: "GET",
          headers,
          cache: "no-store",
          credentials: "same-origin",
          referrerPolicy: "no-referrer",
        });
      } catch {
        throw new AdminApiError(
          "Could not reach community relay server to load lesson audio.",
          0,
          "NETWORK_ERROR",
        );
      }

      if (!response.ok) {
        const data = typeof response.text === "function" ? await parseJsonSafe(response) : null;
        const errCode = (data && (data.error || data.code)) || "HTTP_" + String(response.status);
        const errMsg =
          (data && (data.message || data.detail || data.error)) ||
          "Audio fetch failed with status " + String(response.status);
        if (response.status === 401) {
          handleUnauthorizedExpiry(errMsg);
        }
        throw new AdminApiError(String(errMsg), response.status, String(errCode));
      }

      const headerContentType =
        response.headers && typeof response.headers.get === "function"
          ? response.headers.get("content-type")
          : null;
      if (headerContentType) {
        const ctMime = normalizeCoverMime(headerContentType);
        if (!ALLOWED_CLASSROOM_AUDIO_MIMES.has(ctMime)) {
          throw new AdminApiError(
            "Unsupported audio MIME type: " + ctMime,
            415,
            "INVALID_MEDIA_MIME",
          );
        }
      }

      const headerLenRaw =
        response.headers && typeof response.headers.get === "function"
          ? response.headers.get("content-length")
          : null;
      if (headerLenRaw !== null && headerLenRaw !== undefined && String(headerLenRaw).trim() !== "") {
        const declaredLen = Number.parseInt(String(headerLenRaw).trim(), 10);
        if (Number.isFinite(declaredLen) && declaredLen > MAX_CLASSROOM_AUDIO_BYTES) {
          throw new AdminApiError(
            "Audio file exceeds 15 MB (15,728,640 bytes) limit",
            413,
            "MEDIA_TOO_LARGE",
          );
        }
      }

      if (typeof response.arrayBuffer !== "function") {
        throw new AdminApiError("Invalid audio response body", 502, "INVALID_MEDIA_RESPONSE");
      }
      const arrayBuffer = await response.arrayBuffer();
      if (!arrayBuffer || typeof arrayBuffer.byteLength !== "number" || arrayBuffer.byteLength <= 0) {
        throw new AdminApiError("Relay returned empty audio payload", 502, "INVALID_MEDIA_SIZE");
      }
      if (arrayBuffer.byteLength > MAX_CLASSROOM_AUDIO_BYTES) {
        throw new AdminApiError(
          "Audio file exceeds 15 MB (15,728,640 bytes) limit",
          413,
          "MEDIA_TOO_LARGE",
        );
      }

      return arrayBuffer;
    }

    async function fetchBlossomImageDataUrl(apiPrefix, sha256, fieldLabel) {
      const cleanSha = assertStrictLowerHex64(sha256, fieldLabel || "image.sha256");
      return fetchAuthenticatedImageDataUrl(apiPrefix + cleanSha);
    }

    async function fetchAdminAvatarDataUrl(pubkey) {
      const cleanPubkey = assertStrictLowerHex64(pubkey, "avatar.pubkey");
      return fetchAuthenticatedImageDataUrl("/api/v1/admin/avatars/" + cleanPubkey);
    }

    return {
      hasNip07Extension,
      signNostrEventNip07,
      assertGovernanceSignRequestId,
      assertMemberGroupSlug,
      isAuthenticated() {
        return Boolean(sessionToken);
      },
      getAuthMeta() {
        return {
          authenticated: Boolean(sessionToken),
          authMethod,
          expiresAtUnix,
        };
      },
      wipeSession,

      // Auth endpoints
      async requestNip07Challenge() {
        return request("POST", "/api/v1/admin/auth/challenge", {}, { unauthenticated: true });
      },

      async loginWithNip07() {
        const challenge = await request("POST", "/api/v1/admin/auth/challenge", {}, { unauthenticated: true });
        if (!challenge || typeof challenge.challenge_id !== "string") {
          throw new AdminApiError("Relay returned an invalid auth challenge", 500, "INVALID_CHALLENGE");
        }
        const payload = { challenge_id: challenge.challenge_id };
        const bodyText = JSON.stringify(payload);
        const authHeader = await signNip98Header("POST", "/api/v1/admin/auth/login", bodyText);
        const session = await request("POST", "/api/v1/admin/auth/login", payload, {
          customAuthHeader: authHeader,
          suppressExpiryHook: true,
        });
        setVolatileSession({
          session_token: session.session_token,
          csrf_token: session.csrf_token,
          auth_method: session.auth_method || "nip07",
          expires_at_unix: session.expires_at_unix,
        });
        return session;
      },

      async createQrChallenge() {
        return request("POST", "/api/v1/admin/auth/qr-challenge", {}, { unauthenticated: true });
      },

      async pollQrChallenge(challengeId, pollSecret) {
        const result = await request(
          "POST",
          "/api/v1/admin/auth/qr-poll",
          {
            challenge_id: String(challengeId),
            poll_secret: String(pollSecret),
          },
          { unauthenticated: true },
        );
        if (result && result.status === "approved" && result.session_token) {
          setVolatileSession({
            session_token: result.session_token,
            csrf_token: result.csrf_token,
            auth_method: result.auth_method || "qr_app",
            expires_at_unix: result.expires_at_unix,
          });
        }
        return result;
      },

      async logout() {
        try {
          if (sessionToken) {
            await request("POST", "/api/v1/admin/auth/logout", null, {
              forceBearerCsrf: true,
              suppressExpiryHook: true,
            });
          }
        } catch {
          // Always wipe local volatile RAM session even if relay already expired it
        } finally {
          wipeSession();
        }
      },

      async getMe() {
        return request("GET", "/api/v1/admin/me", null);
      },

      // Same-origin Community Blossom Avatar Proxy (ADR-0006 §16.2)
      async fetchAdminAvatarDataUrl(pubkey) {
        return fetchAdminAvatarDataUrl(pubkey);
      },

      // Map & Location endpoints
      async getMapConfig() {
        return request("GET", "/api/v1/admin/map/config", null);
      },

      async putMapConfig(config) {
        const lat = Number(config && config.center_lat);
        const lon = Number(config && config.center_lon);
        const radiusMeters = Math.trunc(Number(config && config.radius_meters));
        if (!Number.isFinite(lat) || lat < -85.0511 || lat > 85.0511) {
          throw new AdminApiError("Center latitude must be a finite number between -85.0511 and 85.0511", 400, "INVALID_COORDINATES");
        }
        if (!Number.isFinite(lon) || lon < -180 || lon > 180) {
          throw new AdminApiError("Center longitude must be a finite number between -180 and 180", 400, "INVALID_COORDINATES");
        }
        if (!Number.isFinite(radiusMeters) || radiusMeters <= 0) {
          throw new AdminApiError("Radius must be a valid preset in meters", 400, "INVALID_RADIUS");
        }
        return request("PUT", "/api/v1/admin/map/config", {
          center_lat_e5: Math.round(lat * 100000),
          center_lon_e5: Math.round(lon * 100000),
          radius_meters: radiusMeters,
          tile_proxy_enabled: Boolean(config.tile_proxy_enabled),
          osm_sync_enabled: Boolean(config.osm_sync_enabled),
        });
      },

      async syncOsmNow() {
        return request("POST", "/api/v1/admin/map/osm-sync", null);
      },

      // Merchants endpoints
      async getMerchants() {
        return request("GET", "/api/v1/admin/merchants", null);
      },

      async putMerchantStorefront(shopPubkey, payload) {
        const cleanHex = assertHex64(shopPubkey, "shop_pubkey");
        const body = {
          public_shop_lat_e5: Math.round(Number(payload.public_shop_lat_e5)),
          public_shop_lon_e5: Math.round(Number(payload.public_shop_lon_e5)),
          landmark_label: String(payload.landmark_label || "").trim(),
          shop_name: String(payload.shop_name || "").trim(),
          shop_category: String(payload.shop_category || "merchant").trim().toLowerCase(),
          publish_public_pin: Boolean(payload.publish_public_pin),
        };
        if (payload.osm_node_id !== null && payload.osm_node_id !== undefined && String(payload.osm_node_id).trim() !== "") {
          const parsedOsm = Number.parseInt(String(payload.osm_node_id).trim(), 10);
          if (!Number.isFinite(parsedOsm) || parsedOsm <= 0) {
            throw new AdminApiError("OpenStreetMap Node ID must be a positive integer", 400, "INVALID_OSM_ID");
          }
          body.osm_node_id = parsedOsm;
        }
        return request("PUT", "/api/v1/admin/map/merchants/" + cleanHex, body);
      },

      async deleteMerchantStorefront(shopPubkey) {
        const cleanHex = assertHex64(shopPubkey, "shop_pubkey");
        return request("DELETE", "/api/v1/admin/map/merchants/" + cleanHex, null);
      },

      // Merchant Verification Queue & Steward Shop-Linked Invites (ADR-0007 §10)
      async getMerchantClaims() {
        return request("GET", "/api/v1/admin/merchants/claims", null);
      },

      async approveMerchantClaim(claimId, payload) {
        const cleanId = assertClaimId(claimId);
        const src = payload && typeof payload === "object" ? payload : {};
        const body = {};
        const hasLat = src.public_shop_lat_e5 !== undefined && src.public_shop_lat_e5 !== null;
        const hasLon = src.public_shop_lon_e5 !== undefined && src.public_shop_lon_e5 !== null;
        if (hasLat || hasLon) {
          const coords = assertCoordsE5(src.public_shop_lat_e5, src.public_shop_lon_e5);
          body.public_shop_lat_e5 = coords.lat_e5;
          body.public_shop_lon_e5 = coords.lon_e5;
        }
        if (typeof src.shop_name === "string" && src.shop_name.trim() !== "") {
          body.shop_name = src.shop_name.trim();
        }
        if (typeof src.shop_category === "string" && src.shop_category.trim() !== "") {
          body.shop_category = src.shop_category.trim().toLowerCase();
        }
        if (typeof src.landmark_label === "string" && src.landmark_label.trim() !== "") {
          body.landmark_label = src.landmark_label.trim();
        }
        if (typeof src.review_reason === "string" && src.review_reason.trim() !== "") {
          body.review_reason = src.review_reason.trim();
        }
        return request("POST", "/api/v1/admin/merchants/claims/" + cleanId + "/approve", body);
      },

      async rejectMerchantClaim(claimId, reviewReason) {
        const cleanId = assertClaimId(claimId);
        const cleanReason = String(reviewReason || "").trim();
        if (!cleanReason || cleanReason.length > 280) {
          throw new AdminApiError(
            "Rejection review_reason is required (1 to 280 characters)",
            400,
            "INVALID_REVIEW_REASON",
          );
        }
        return request("POST", "/api/v1/admin/merchants/claims/" + cleanId + "/reject", {
          review_reason: cleanReason,
        });
      },

      async createShopInvite(payload) {
        const src = payload && typeof payload === "object" ? payload : {};
        const shopName = String(src.shop_name || "").trim();
        if (!shopName || shopName.length > 64) {
          throw new AdminApiError("shop_name is required (1 to 64 characters)", 400, "INVALID_SHOP_NAME");
        }
        const shopCategory = String(src.shop_category || "merchant").trim().toLowerCase() || "merchant";
        if (shopCategory.length > 32) {
          throw new AdminApiError("shop_category must be at most 32 characters", 400, "INVALID_SHOP_CATEGORY");
        }
        const landmarkLabel = String(src.landmark_label || "").trim();
        if (!landmarkLabel || landmarkLabel.length > 96) {
          throw new AdminApiError("landmark_label is required (1 to 96 characters)", 400, "INVALID_LANDMARK");
        }
        const coords = assertCoordsE5(src.public_shop_lat_e5, src.public_shop_lon_e5);
        const rawHours = Number(src.ttl_hours);
        const rawSeconds =
          typeof src.ttl_seconds === "number" && Number.isFinite(src.ttl_seconds)
            ? src.ttl_seconds
            : Number.isFinite(rawHours) && rawHours > 0
              ? rawHours * 3600
              : 3600;
        const ttlSeconds = Math.min(604800, Math.max(300, Math.trunc(rawSeconds)));

        const body = {
          shop_name: shopName,
          shop_category: shopCategory,
          public_shop_lat_e5: coords.lat_e5,
          public_shop_lon_e5: coords.lon_e5,
          landmark_label: landmarkLabel,
          ttl_seconds: ttlSeconds,
        };
        if (src.osm_node_id !== null && src.osm_node_id !== undefined && String(src.osm_node_id).trim() !== "") {
          const parsedOsm = Number.parseInt(String(src.osm_node_id).trim(), 10);
          if (!Number.isFinite(parsedOsm) || parsedOsm <= 0) {
            throw new AdminApiError("OpenStreetMap Node ID must be a positive integer", 400, "INVALID_OSM_ID");
          }
          body.osm_node_id = parsedOsm;
        }
        return request("POST", "/api/v1/admin/merchants/shop-invite", body);
      },

      // Classroom Authoring & Zero-Custody Phone Signing Queue (ADR-0006 §13)
      async getClassroom() {
        return request("GET", "/api/v1/admin/classroom", null);
      },

      async publishClassroomEvent(signedEvent) {
        const cleanEvent = sanitizeSignedClassroomEvent(signedEvent);
        return request("POST", "/api/v1/admin/classroom/publish", {
          event: cleanEvent,
        });
      },

      async deleteClassroomEventNip07(signedKind5Event) {
        const cleanEvent = sanitizeSignedClassroomDeleteEvent(signedKind5Event);
        return request("POST", "/api/v1/admin/classroom/delete", {
          event: cleanEvent,
        });
      },

      async createClassroomSignRequest(draft) {
        const src = draft && typeof draft === "object" ? draft : {};
        const kind = assertClassroomSignKind(src.kind);
        const tags = normalizeEventTags(src.tags);
        const content = typeof src.content === "string" ? src.content : String(src.content ?? "");
        const summaryLabel = String(src.summary_label || "").trim();
        if (!summaryLabel || summaryLabel.length > 128) {
          throw new AdminApiError("summary_label is required (1 to 128 characters)", 400, "INVALID_SUMMARY_LABEL");
        }
        return request("POST", "/api/v1/admin/classroom/sign-requests", {
          kind,
          tags,
          content,
          summary_label: summaryLabel,
        });
      },

      async getPendingSignRequests() {
        return request("GET", "/api/v1/admin/classroom/sign-requests/pending", null);
      },

      async cancelClassroomSignRequest(reqId) {
        const cleanId = assertSignRequestId(reqId);
        return request("DELETE", "/api/v1/admin/classroom/sign-requests/" + cleanId, null);
      },

      // Classroom Course Cover Upload & CSP-Safe Same-Origin Preview (ADR-0006 §14.1)
      async uploadClassroomCover(file) {
        return uploadBlossomImageBinary("/api/v1/admin/classroom/cover-upload", file, "cover image");
      },

      async fetchClassroomCoverDataUrl(sha256) {
        return fetchBlossomImageDataUrl("/api/v1/admin/classroom/covers/", sha256, "cover.sha256");
      },

      // Classroom Media Upload (<= 5 MiB Images, <= 15 MiB Audio) & Same-Origin CSP-Safe Preview (ADR-0006 §17.3)
      async uploadClassroomMedia(file, mimeType) {
        return uploadClassroomMedia(file, mimeType);
      },

      async fetchClassroomMediaImageDataUrl(sha256) {
        return fetchClassroomMediaImageDataUrl(sha256);
      },

      async fetchClassroomMediaAudioBuffer(sha256) {
        return fetchClassroomMediaAudioBuffer(sha256);
      },

      // Community Profile, Live NIP-11 Overlay & CSP-Safe Media (ADR-0006 §15.2)
      async getCommunityProfile() {
        return request("GET", "/api/v1/admin/profile", null);
      },

      async putCommunityProfile(payload) {
        const src = payload && typeof payload === "object" ? payload : {};
        const displayName = String(src.display_name || "").trim();
        if (!displayName || Array.from(displayName).length > 64) {
          throw new AdminApiError("display_name is required (1 to 64 characters)", 400, "INVALID_DISPLAY_NAME");
        }
        const description = String(src.description ?? "").trim();
        if (Array.from(description).length > 500) {
          throw new AdminApiError("description must be at most 500 characters", 400, "INVALID_DESCRIPTION");
        }
        const welcomeMessage = String(src.welcome_message ?? "").trim();
        if (Array.from(welcomeMessage).length > 500) {
          throw new AdminApiError("welcome_message must be at most 500 characters", 400, "INVALID_WELCOME_MESSAGE");
        }
        const contact = String(src.contact ?? "").trim();
        if (Array.from(contact).length > 128) {
          throw new AdminApiError("contact must be at most 128 characters", 400, "INVALID_CONTACT");
        }
        const defaultLanguage = String(src.default_language || "").trim();
        if (!LANGUAGE_TAG_RE.test(defaultLanguage)) {
          throw new AdminApiError("default_language must be a valid 2-16 character language tag", 400, "INVALID_LANGUAGE");
        }
        const defaultCurrency = String(src.default_currency || "").trim().toUpperCase();
        if (!CURRENCY_CODE_RE.test(defaultCurrency)) {
          throw new AdminApiError("default_currency must be 3 to 4 uppercase ASCII letters", 400, "INVALID_CURRENCY");
        }
        const marketCategories = validateMarketCategoriesPayload(src.market_categories);
        const avatarImageUrl = validateOptionalBlossomUrl(src.avatar_image_url, "avatar_image_url");
        const bannerImageUrl = validateOptionalBlossomUrl(src.banner_image_url, "banner_image_url");

        return request("PUT", "/api/v1/admin/profile", {
          display_name: displayName,
          description,
          welcome_message: welcomeMessage,
          contact,
          default_language: defaultLanguage,
          default_currency: defaultCurrency,
          tourist_can_post_general: Boolean(src.tourist_can_post_general),
          market_categories: marketCategories,
          avatar_image_url: avatarImageUrl,
          banner_image_url: bannerImageUrl,
        });
      },

      async uploadProfileMedia(file) {
        return uploadBlossomImageBinary("/api/v1/admin/profile/media-upload", file, "profile image");
      },

      async fetchProfileMediaDataUrl(sha256) {
        return fetchBlossomImageDataUrl("/api/v1/admin/profile/media/", sha256, "media.sha256");
      },

      // Townsquare Moderation, Hybrid Reports & Official Announcements (ADR-0006 §15.3)
      async getAdminTownsquare() {
        return request("GET", "/api/v1/admin/townsquare", null);
      },

      async removeTownsquarePost(eventId, reason) {
        const cleanHex = assertHex64(eventId, "event_id");
        const cleanReason = assertModerationReason(reason, "Removal reason");
        return request("POST", "/api/v1/admin/townsquare/posts/" + cleanHex + "/remove", {
          reason: cleanReason,
        });
      },

      async dismissTownsquareReport(eventId, reason) {
        const cleanHex = assertHex64(eventId, "event_id");
        const cleanReason = assertModerationReason(reason, "Dismissal reason");
        return request("POST", "/api/v1/admin/townsquare/reports/" + cleanHex + "/dismiss", {
          reason: cleanReason,
        });
      },

      async putTownsquarePolicy(touristCanPostGeneral) {
        const enabled =
          touristCanPostGeneral && typeof touristCanPostGeneral === "object"
            ? Boolean(touristCanPostGeneral.tourist_can_post_general)
            : Boolean(touristCanPostGeneral);
        return request("PUT", "/api/v1/admin/townsquare/policy", {
          tourist_can_post_general: enabled,
        });
      },

      async putAnnouncementPins(eventIds) {
        if (!Array.isArray(eventIds) || eventIds.length > 2) {
          throw new AdminApiError("Pinned announcements must contain 0 to 2 unique event IDs", 400, "INVALID_ANNOUNCEMENT_PINS");
        }
        const cleanIds = [];
        const seen = new Set();
        for (let i = 0; i < eventIds.length; i += 1) {
          const hex = assertHex64(eventIds[i], "event_ids[" + String(i) + "]");
          if (seen.has(hex)) {
            throw new AdminApiError("Duplicate event_id in announcement pins", 400, "INVALID_ANNOUNCEMENT_PINS");
          }
          seen.add(hex);
          cleanIds.push(hex);
        }
        return request("PUT", "/api/v1/admin/townsquare/announcements/pins", {
          event_ids: cleanIds,
        });
      },

      async publishTownsquareAnnouncement(signedEvent, pin) {
        const cleanEvent = sanitizeSignedEventOfKind(
          signedEvent,
          1,
          "INVALID_ANNOUNCEMENT_KIND",
          "Announcement event kind must be 1",
        );
        return request("POST", "/api/v1/admin/townsquare/announcements/publish", {
          event: cleanEvent,
          pin: Boolean(pin),
        });
      },

      // NIP-29 Community Group Chats Management (ADR-0006 §15.4)
      async getAdminChats() {
        return request("GET", "/api/v1/admin/chats", null);
      },

      async publishOfficialGroup(signedEvent) {
        const cleanEvent = sanitizeSignedEventOfKind(
          signedEvent,
          30078,
          "INVALID_GROUP_EVENT_KIND",
          "Official community group metadata event kind must be 30078",
        );
        return request("POST", "/api/v1/admin/chats/groups/publish", {
          event: cleanEvent,
        });
      },

      async archiveCommunityGroup(slug, reason) {
        const cleanSlug = assertMemberGroupSlug(slug);
        const cleanReason = assertModerationReason(reason, "Archive reason");
        return request("POST", "/api/v1/admin/chats/groups/" + cleanSlug + "/archive", {
          reason: cleanReason,
        });
      },

      async restoreCommunityGroup(slug, reason) {
        const cleanSlug = assertMemberGroupSlug(slug);
        const cleanReason = assertModerationReason(reason, "Restore reason");
        return request("POST", "/api/v1/admin/chats/groups/" + cleanSlug + "/restore", {
          reason: cleanReason,
        });
      },

      async getGroupMessages(slug) {
        const cleanSlug = assertMemberGroupSlug(slug);
        return request("GET", "/api/v1/admin/chats/groups/" + cleanSlug + "/messages", null);
      },

      async removeGroupMessage(eventId, reason) {
        const cleanHex = assertHex64(eventId, "event_id");
        const cleanReason = assertModerationReason(reason, "Removal reason");
        return request("POST", "/api/v1/admin/chats/messages/" + cleanHex + "/remove", {
          reason: cleanReason,
        });
      },

      // Zero-Custody Governance Phone Signing Queue (gsq_<24lowerhex>, ADR-0006 §15.4 #6)
      async createGovernanceSignRequest(draft) {
        const src = draft && typeof draft === "object" ? draft : {};
        const kind = assertGovernanceKind(src.kind);
        const tags = normalizeEventTags(src.tags);
        const content = typeof src.content === "string" ? src.content : String(src.content ?? "");
        const summaryLabel = String(src.summary_label || "").trim();
        if (!summaryLabel || summaryLabel.length > 128) {
          throw new AdminApiError("summary_label is required (1 to 128 characters)", 400, "INVALID_SUMMARY_LABEL");
        }
        return request("POST", "/api/v1/admin/governance/sign-requests", {
          kind,
          tags,
          content,
          summary_label: summaryLabel,
          pin_after_publish: kind === 1 ? Boolean(src.pin_after_publish) : false,
        });
      },

      async getPendingGovernanceSignRequests() {
        return request("GET", "/api/v1/admin/governance/sign-requests/pending", null);
      },

      async cancelGovernanceSignRequest(reqId) {
        const cleanId = assertGovernanceSignRequestId(reqId);
        return request("DELETE", "/api/v1/admin/governance/sign-requests/" + cleanId, null);
      },

      // Members & Invites endpoints
      async getMembers() {
        return request("GET", "/api/v1/admin/members", null);
      },

      async putMemberRoles(pubkey, roles) {
        const cleanHex = assertHex64(pubkey, "pubkey");
        return request("PUT", "/api/v1/admin/members/" + cleanHex + "/roles", {
          roles: Array.isArray(roles) ? roles.map((r) => String(r)) : [],
        });
      },

      async postMemberBan(pubkey, banned, reason) {
        const cleanHex = assertHex64(pubkey, "pubkey");
        const cleanReason = String(reason || "").trim();
        const body = { unban: !Boolean(banned) };
        if (cleanReason) {
          body.reason = cleanReason;
        }
        return request("POST", "/api/v1/admin/members/" + cleanHex + "/ban", body);
      },

      async getInvites() {
        return request("GET", "/api/v1/admin/invites", null);
      },

      async createInvite(payload) {
        const rawHours = Number(payload && payload.ttl_hours);
        const rawSeconds =
          payload && typeof payload.ttl_seconds === "number" && Number.isFinite(payload.ttl_seconds)
            ? payload.ttl_seconds
            : (Number.isFinite(rawHours) && rawHours > 0 ? rawHours : 24) * 3600;
        const ttlSeconds = Math.min(604800, Math.max(300, Math.trunc(rawSeconds)));
        const maxUses = Math.min(100, Math.max(1, Math.trunc(Number(payload && payload.max_uses) || 1)));
        return request("POST", "/api/v1/admin/invites", {
          role: String((payload && payload.role) || "neighbor"),
          max_uses: maxUses,
          ttl_seconds: ttlSeconds,
        });
      },

      async deleteInvite(codeSha256) {
        const cleanHex = assertHex64(codeSha256, "code_sha256");
        return request("DELETE", "/api/v1/admin/invites/" + cleanHex, null);
      },

      // Audit Log endpoint
      async getAuditLog() {
        return request("GET", "/api/v1/admin/audit-log", null);
      },
    };
  }

  root.KijijiApi = Object.freeze({
    AdminApiError,
    createAdminApi,
    hasNip07Extension,
    signNostrEventNip07,
    assertGovernanceSignRequestId,
    assertMemberGroupSlug,
    readImageFileAsDataUrl: readBlobAsSafeImageDataUrl,
    isSafeImageDataUrl,
    parseBlossomCoverUrl,
    normalizeClassroomMediaMime,
    ALLOWED_COVER_MIMES,
    MAX_COVER_BYTES,
    ALLOWED_CLASSROOM_IMAGE_MIMES,
    ALLOWED_CLASSROOM_AUDIO_MIMES,
    MAX_CLASSROOM_IMAGE_BYTES,
    MAX_CLASSROOM_AUDIO_BYTES,
  });
})(typeof globalThis !== "undefined" ? globalThis : window);
