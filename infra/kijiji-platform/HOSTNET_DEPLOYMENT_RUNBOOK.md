# Kijiji Neutral Platform VPS Deployment Runbook — Hostnet Ubuntu 24.04 LTS (`getkijiji.com`)

- **Governed By:** [`ADR-0006` §18.4](../../docs/adr/ADR-0006-kijiji-neutral-platform-presence-admin-and-classroom.md) & `SEC-FC-12`
- **Scope:** Neutral Kijiji platform infrastructure (`getkijiji.com` & `docs.getkijiji.com`) hosting strictly:
  1. Mode B Breez Hosted LNURL Reverse Proxy (`/.well-known/lnurlp/*`, `/lnurlp/*`, `/lnurlpay/*`) with a documented 5-line Mode A self-hosted `breez-lnurl` exit swap,
  2. Neutral `platform_nip05` Registry (`PCA_SERVER_MODE=platform_nip05`, zero Nostr WebSocket relay, zero Blossom media storage, zero Admin API),
  3. Signed FOSS Release Artifact Downloads (`/download/*` — `.apk`, `SHA256SUMS.txt`, `.asc`, `.minisig`, `.sha256` only), and
  4. Static Astro Documentation Portal (`https://docs.getkijiji.com`).
- **Decoupling Invariant:** Completely isolated from every individual community BYOR relay (`infra/compose/docker-compose.byor.yml` is untouched and runs on separate hosts).

> [!CAUTION]
> **Zero Real Secrets in Git (`10-security-invariants.md` #1):** Store `/etc/kijiji-platform/.env.platform` strictly outside Git with `chmod 0600 root:root`. Never paste real `BREEZ_PROXY_SHARED_SECRET` values, ACME emails, or private keys into commits, logs, or issue trackers.

---

## 1. Hostnet DNS Configuration (Zero Wildcard `*` Records)

In the Hostnet DNS control panel for `getkijiji.com`, create **ONLY** explicit `A` (and optional `AAAA`) records pointing to the Hostnet Ubuntu 24.04 VPS IPv4 (and IPv6 if enabled):

| Record Name | Type | Target | Purpose |
|---|---|---|---|
| `@` (`getkijiji.com`) | `A` | `<VPS_PUBLIC_IPV4>` | Mode B LNURL Reverse Proxy, Platform NIP-05, signed `/download/*` releases |
| `docs` (`docs.getkijiji.com`) | `A` | `<VPS_PUBLIC_IPV4>` | Static Astro documentation portal |
| `platform` *(optional)* | `A` | `<VPS_PUBLIC_IPV4>` | Optional administrative SSH alias (never exposed via Caddy) |

> **Security Rule:** Do **NOT** create a wildcard `*.getkijiji.com` DNS record.

Verify DNS propagation before starting Caddy ACME issuance:

```bash
dig +short A getkijiji.com
dig +short A docs.getkijiji.com
```

---

## 2. Ubuntu 24.04 VPS Initial Hardening (`ufw`, SSH Key-Only, Unattended Upgrades, Docker)

Connect as your initial provisioning user and execute on the fresh Hostnet Ubuntu 24.04 LTS VPS:

```bash
# 1. System update + baseline security packages + unattended-upgrades
sudo apt-get update
sudo apt-get upgrade -y
sudo apt-get install -y --no-install-recommends \
  ca-certificates curl gnupg ufw fail2ban unattended-upgrades sqlite3 openssl rsync

sudo dpkg-reconfigure -f noninteractive unattended-upgrades

# 2. Create non-root ops user (if not already provisioned) with SSH authorized_keys
sudo adduser --disabled-password --gecos "Kijiji Platform Ops" kijijiops
sudo usermod -aG sudo kijijiops
sudo install -d -m 0700 -o kijijiops -g kijijiops /home/kijijiops/.ssh
# Copy your verified Ed25519 public key into /home/kijijiops/.ssh/authorized_keys (chmod 0600)

# 3. Lock SSH to key-only authentication (verify login from a second terminal BEFORE closing!)
sudo tee /etc/ssh/sshd_config.d/99-kijiji-hardening.conf >/dev/null <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers kijijiops
X11Forwarding no
EOF
sudo sshd -t
sudo systemctl reload ssh

# 4. Firewall: permit strictly SSH (22/tcp), HTTP ACME/redirect (80/tcp), HTTPS (443/tcp)
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp comment 'SSH key-only'
sudo ufw allow 80/tcp comment 'Caddy ACME HTTP-01 + HTTPS redirect'
sudo ufw allow 443/tcp comment 'Caddy TLS 1.2/1.3'
sudo ufw --force enable
sudo ufw status verbose

# 5. Install official Docker Engine + Docker Compose v2 plugin
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "${VERSION_CODENAME}") stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
sudo usermod -aG docker kijijiops
docker compose version
```

---

## 3. Out-of-Git `.env.platform`, Breez Reverse Proxy Secret & Digest-Pinned Images

Create the static host directories and out-of-Git environment file with `0600` permissions:

```bash
sudo install -d -m 0700 /etc/kijiji-platform
sudo install -d -m 0755 /srv/kijiji/website/releases /srv/kijiji/docs-site/releases /srv/kijiji/download
sudo install -d -m 0700 /var/backups/kijiji-platform

# Create initial placeholder releases using RELATIVE symlinks inside the parent mounts
# (`/srv/kijiji/website:/srv/website:ro` and `/srv/kijiji/docs-site:/srv/docs-site:ro`)
# so atomic symlink flips take effect without restarting Caddy (`OPS-FC-01`)
sudo install -d -m 0755 /srv/kijiji/website/releases/initial /srv/kijiji/docs-site/releases/initial
sudo ln -sfn releases/initial /srv/kijiji/website/dist
sudo ln -sfn releases/initial /srv/kijiji/docs-site/dist

# Copy template strictly outside Git
sudo install -m 0600 infra/kijiji-platform/.env.platform.example /etc/kijiji-platform/.env.platform
```

Edit `/etc/kijiji-platform/.env.platform` (`sudo nano /etc/kijiji-platform/.env.platform`):

1. **`PCA_PLATFORM_DOMAIN=getkijiji.com`**
2. **`ACME_EMAIL=<REDACTED_SECRET>`** — set your Let's Encrypt operational alert email.
3. **`PCA_TRUSTED_PROXY_IP=172.30.0.2`** — MUST match `platform-edge-caddy`'s static IPAM address in `docker-compose.platform.yml`.
4. **`BREEZ_PROXY_SHARED_SECRET=<REDACTED_SECRET>`** — coordinate Mode B custom-domain onboarding with Breez for `getkijiji.com`, store the shared secret strictly in `/etc/kijiji-platform/.env.platform`, and confirm `Caddyfile.platform` forwards it strictly via replace-only `header_up X-Breez-Reverse-Proxy-Shared-Secret {$BREEZ_PROXY_SHARED_SECRET}` with R3.3 log deletion active (`request>headers>X-Breez-Reverse-Proxy-Shared-Secret delete`).
5. **Pin Immutable `@sha256:` OCI Digests (R3.6 `<60s` Rollback):**
   ```bash
   docker buildx imagetools inspect caddy:2.9.1-alpine
   # Record exact multi-arch manifest digest in CADDY_IMAGE=caddy@sha256:<64-HEX>
   # Record exact release digest in PLATFORM_NIP05_IMAGE=ghcr.io/kijiji-community/pca-relay-server@sha256:<64-HEX>
   ```

Validate Compose & Caddy configuration before launching (note `sudo` is required to read `0600 root:root` `/etc/kijiji-platform/.env.platform`):

```bash
sudo docker compose -f infra/kijiji-platform/docker-compose.platform.yml \
  --env-file /etc/kijiji-platform/.env.platform config --quiet

CADDY_IMG="$(sudo awk -F= '$1=="CADDY_IMAGE"{print $2}' /etc/kijiji-platform/.env.platform)"
sudo docker run --rm \
  --env-file /etc/kijiji-platform/.env.platform \
  -v "$(pwd)/infra/kijiji-platform/Caddyfile.platform:/etc/caddy/Caddyfile:ro" \
  "${CADDY_IMG}" \
  caddy validate --config /etc/caddy/Caddyfile
```

Pull digest-pinned images and launch the hardened two-container stack (`--no-build` avoids building against `@sha256:` image references on a fresh VPS; if building `platform-nip05` from source, build and publish on a build workstation first and pin the resolved `@sha256:` digest in `.env.platform`):

```bash
sudo docker compose -f infra/kijiji-platform/docker-compose.platform.yml \
  --env-file /etc/kijiji-platform/.env.platform pull

sudo docker compose -f infra/kijiji-platform/docker-compose.platform.yml \
  --env-file /etc/kijiji-platform/.env.platform up -d --no-build

sudo docker compose -f infra/kijiji-platform/docker-compose.platform.yml ps
```

Verify post-boot invariants (all MUST pass):

```bash
# 1. Zero-enumeration NIP-05 probe -> HTTP 200 {"names":{}}
curl -fsS "https://getkijiji.com/.well-known/nostr.json?name=__kijiji_probe__"

# 2. Internal routes MUST return external 404
for p in /healthz /readyz /metrics /admin/ /ws; do
  code="$(curl -s -o /dev/null -w '%{http_code}' "https://getkijiji.com${p}")"
  echo "${p} => HTTP ${code}"
  test "${code}" = "404"
done

# 3. Verify access logs contain ZERO uri_query, client IPs, or secret headers
sudo docker logs --tail 20 "$(sudo docker ps -q --filter status=running --filter label=com.docker.compose.service=platform-edge-caddy)"
```

---

## 4. Atomic Astro Website & `docs-site/dist/` Rollout (`https://getkijiji.com/` & `https://docs.getkijiji.com/`)

Deploy the static Kijiji website (`/srv/kijiji/website/dist`) and Astro Starlight docs (`/srv/kijiji/docs-site/dist`) **before** running the first `kijiji-platform-healthcheck.service` verification so both origins immediately serve `HTTP 200`. Build each static `dist/` bundle cleanly offline on a build workstation, then publish atomically using timestamped release directories and **relative** symlinks (`dist -> releases/<REL_ID>`) inside their mounted parent directories (zero partial-write windows, zero Caddy restart required):

```bash
REL_ID="$(date -u +%Y%m%dT%H%M%SZ)"

# 1. Static Kijiji Website (`https://getkijiji.com/`)
WEB_TARGET="/srv/kijiji/website/releases/${REL_ID}"
sudo install -d -m 0755 "${WEB_TARGET}"
sudo rsync -a --delete --chmod=Du=rwx,Dg=rx,Do=rx,Fu=rw,Fg=r,Fo=r ./website-dist/ "${WEB_TARGET}/"
sudo ln -sfn "releases/${REL_ID}" /srv/kijiji/website/dist
curl -fsSI https://getkijiji.com/ | head -n 10

# 2. Static Astro Starlight Docs (`https://docs.getkijiji.com/`)
DOCS_TARGET="/srv/kijiji/docs-site/releases/${REL_ID}"
sudo install -d -m 0755 "${DOCS_TARGET}"
sudo rsync -a --delete --chmod=Du=rwx,Dg=rx,Do=rx,Fu=rw,Fg=r,Fo=r ./docs-site/dist/ "${DOCS_TARGET}/"
sudo ln -sfn "releases/${REL_ID}" /srv/kijiji/docs-site/dist
curl -fsSI https://docs.getkijiji.com/ | head -n 10
```

> [!NOTE]
> **Hash-Pinned CSP Maintenance (Zero `'unsafe-inline'` in `script-src`):** `Caddyfile.platform` pins exact SHA-256 hashes for every inline `<script>` and `<style>` block emitted by the static website (`@website_get`) and Astro Starlight docs (`docs.getkijiji.com`, plus `'wasm-unsafe-eval'` + `worker-src 'self'` for Pagefind WASM search). Whenever a website or docs rebuild changes any inline `<script>` or `<style>` block, recompute the exact SHA-256 CSP hashes, update `Caddyfile.platform`, validate via `caddy validate`, and reload `platform-edge-caddy`.

Retain the last 3 release directories under `/srv/kijiji/website/releases/` and `/srv/kijiji/docs-site/releases/` for instant `< 1 s` relative-symlink rollback.

---

## 5. Install Daily SQLite Backup & 5-Minute Non-Spending Healthcheck Timers

```bash
sudo install -m 0750 infra/kijiji-platform/ops/kijiji-platform-backup.sh /usr/local/sbin/kijiji-platform-backup.sh
sudo install -m 0644 infra/kijiji-platform/ops/kijiji-platform-backup.{service,timer} /etc/systemd/system/

sudo install -m 0750 infra/kijiji-platform/ops/kijiji-platform-healthcheck.sh /usr/local/sbin/kijiji-platform-healthcheck.sh
sudo install -m 0644 infra/kijiji-platform/ops/kijiji-platform-healthcheck.{service,timer} /etc/systemd/system/

sudo systemctl daemon-reload
sudo systemctl enable --now kijiji-platform-backup.timer kijiji-platform-healthcheck.timer

# Execute both once immediately to verify clean exit 0 (after Section 4 docs rollout!)
sudo systemctl start kijiji-platform-backup.service
sudo systemctl start kijiji-platform-healthcheck.service
sudo journalctl -u kijiji-platform-backup.service -u kijiji-platform-healthcheck.service -n 20 --no-pager
```

---

## 6. Publishing Verified Signed FOSS Releases under `/download/`

Only publish artifacts signed during the offline/hardware release ceremony ([`REPRODUCIBLE_RELEASE_AND_SIGNING_RUNBOOK.md`](../../docs/ops/REPRODUCIBLE_RELEASE_AND_SIGNING_RUNBOOK.md) §3). `Caddyfile.platform` strictly serves `GET`/`HEAD` matching `^/download/[A-Za-z0-9][A-Za-z0-9._-]*\.(apk|txt|asc|minisig|sha256)$` with `Content-Disposition: attachment` on `.apk`:

```bash
# 1. Verify cryptographic signatures & hashes in a staging directory BEFORE moving into /srv/kijiji/download/
cd /tmp/kijiji-release-stage
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
minisign -Vm SHA256SUMS.txt -P "<PROJECT_RELEASE_MINISIGN_PUBKEY>" -x SHA256SUMS.txt.minisig
sha256sum --ignore-missing -c SHA256SUMS.txt

# 2. Publish with read-only 0644 permissions
sudo install -m 0644 \
  org.kijiji.community-*-foss-arm64-v8a.apk \
  org.kijiji.community-*-foss-armeabi-v7a.apk \
  SHA256SUMS.txt SHA256SUMS.txt.asc SHA256SUMS.txt.minisig \
  /srv/kijiji/download/

# 3. Verify headers on BOTH checksum manifest AND signed APK
#    (`Content-Security-Policy: default-src 'none'; sandbox` on all files,
#     `Content-Disposition: attachment` strictly on `.apk`)
curl -fsSI "https://getkijiji.com/download/SHA256SUMS.txt"
APK_FILE="$(basename "$(ls -1 /srv/kijiji/download/org.kijiji.community-*-foss-arm64-v8a.apk | sort | tail -n 1)")"
curl -fsSI "https://getkijiji.com/download/${APK_FILE}" | grep -iE '^(HTTP/|content-disposition:|content-security-policy:|x-content-type-options:)'
```

---

## 7. Hostnet Acronis Off-Box Backup Verification

1. Enable **Hostnet Acronis VPS Daily Snapshots** in the Hostnet client portal (at least 7–14 days retention).
2. Because `kijiji-platform-backup.timer` runs daily at `03:15 UTC` and writes verified, consistent SQLite `.backup` archives (`chmod 0600` + `.sha256`) into `/var/backups/kijiji-platform/`, Hostnet Acronis snapshots automatically capture crash-consistent database archives even if the snapshot runs mid-transaction.
3. Monthly restore drill (non-destructive verification in `/tmp`):
   ```bash
   LATEST="$(ls -1t /var/backups/kijiji-platform/platform-nip05-*.db.gz | head -n 1)"
   (cd /var/backups/kijiji-platform && sha256sum -c "$(basename "${LATEST}").sha256")
   gzip -dc "${LATEST}" > /tmp/verify-restore.db
   sqlite3 /tmp/verify-restore.db "PRAGMA integrity_check; SELECT COUNT(*) FROM community_handles;"
   rm -f /tmp/verify-restore.db
   ```

---

## 8. Single-Command Rollback (`< 60 s`)

- **Rollback `platform-nip05` or `platform-edge-caddy` OCI image:** restore the previous `@sha256:` digest in `/etc/kijiji-platform/.env.platform` and re-apply:
  ```bash
  sudo docker compose -f infra/kijiji-platform/docker-compose.platform.yml \
    --env-file /etc/kijiji-platform/.env.platform pull
  sudo docker compose -f infra/kijiji-platform/docker-compose.platform.yml \
    --env-file /etc/kijiji-platform/.env.platform up -d --no-build
  ```
- **Rollback Static Website or Astro `docs-site/dist/` (`< 1 s`, zero container restart):** flip the relative symlink back to the previous timestamped release directory:
  ```bash
  sudo ln -sfn "releases/<PREVIOUS_WEB_REL_ID>" /srv/kijiji/website/dist
  sudo ln -sfn "releases/<PREVIOUS_DOCS_REL_ID>" /srv/kijiji/docs-site/dist
  ```
- **Exit Sovereignty Escape Hatch (Mode B -> Mode A Self-Hosted `breez-lnurl`):** uncomment the 4-line `reverse_proxy breez-lnurl:8081` block in `Caddyfile.platform`, comment out `reverse_proxy https://breez.tips`, validate with `caddy validate`, and reload `platform-edge-caddy` with zero client downtime or handle migration!
