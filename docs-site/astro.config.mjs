// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
  site: 'https://docs.getkijiji.com',
  compressHTML: true,
  vite: {
    build: {
      assetsInlineLimit: 0,
    },
    server: {
      fs: {
        allow: ['..'],
      },
    },
  },
  integrations: [
    starlight({
      title: 'kijiji docs',
      description:
        'Technical documentation and self-hosting wiki for Kijiji — community relay, non-custodial Spark wallet, Admin Dashboard, and developer architecture.',
      defaultLocale: 'root',
      locales: {
        root: {
          label: 'English',
          lang: 'en',
        },
      },
      logo: {
        light: '../design/app-icon/definitief/svg/rounded-donker.svg',
        dark: '../design/app-icon/definitief/svg/rounded-licht.svg',
        alt: 'kijiji',
        replacesTitle: false,
      },
      social: [
        { icon: 'github', label: 'GitHub', href: 'https://github.com/Rindingvijk/Kijiji' },
        { icon: 'external', label: 'getkijiji.com', href: 'https://getkijiji.com' },
      ],
      editLink: {
        baseUrl: 'https://github.com/Rindingvijk/Kijiji/edit/master/docs-site/',
      },
      favicon: '/favicon.svg',
      head: [
        { tag: 'link', attrs: { rel: 'icon', href: '/favicon.ico', sizes: '48x48' } },
        { tag: 'link', attrs: { rel: 'apple-touch-icon', href: '/apple-touch-icon.png' } },
        { tag: 'link', attrs: { rel: 'manifest', href: '/site.webmanifest' } },
        { tag: 'meta', attrs: { name: 'theme-color', content: '#E5B22D' } },
      ],
      customCss: [
        '@fontsource/public-sans/400.css',
        '@fontsource/public-sans/500.css',
        '@fontsource/public-sans/600.css',
        '@fontsource/public-sans/700.css',
        '@fontsource/public-sans/800.css',
        '@fontsource/jetbrains-mono/400.css',
        '@fontsource/jetbrains-mono/500.css',
        '@fontsource/jetbrains-mono/600.css',
        './src/styles/kijiji-docs.css',
      ],
      expressiveCode: {
        themes: ['github-dark-default'],
        styleOverrides: {
          borderRadius: '14px',
          codeBackground: '#1E1512',
          codeFontFamily: "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace",
          frames: {
            editorTabBarBackground: '#261A16',
            editorActiveTabBackground: '#33251F',
            terminalTitlebarBackground: '#261A16',
            terminalBackground: '#1E1512',
            frameBoxShadowCssValue: '0 4px 16px rgba(30, 21, 18, 0.12)',
          },
        },
      },
      pagination: true,
      lastUpdated: false,
      credits: false,
      sidebar: [
        {
          label: 'Overview',
          items: [
            { label: 'Introduction & Architecture', slug: 'overview/architecture' },
            { label: 'Implementation Status', slug: 'overview/status' },
          ],
        },
        {
          label: 'Self-Hosting',
          items: [
            { label: 'BYOR Docker Compose', slug: 'self-hosting/byor-docker' },
            { label: 'Environment & Preflight', slug: 'self-hosting/environment-and-preflight' },
            { label: 'Caddy TLS, CSP & LNURL', slug: 'self-hosting/caddy-tls-and-lnurl' },
            { label: 'Start9 & Umbrel Packaging', slug: 'self-hosting/start9-and-umbrel' },
            { label: 'Backups & Dual Storage', slug: 'self-hosting/backups-and-storage' },
            { label: '1-Click Sovereign Exit', slug: 'self-hosting/sovereign-exit' },
            { label: 'Monitoring, SLOs & Rollback', slug: 'self-hosting/monitoring-and-rollback' },
          ],
        },
        {
          label: 'The Kijiji App',
          items: [
            { label: '7-Tab Shell & Design Contract', slug: 'app/shell-and-design' },
            { label: 'Self-Custody Spark Wallet', slug: 'app/wallet-and-spark' },
            { label: 'Local Market & Merchant Map', slug: 'app/market-and-map' },
            { label: 'Countertop POS & Receipts', slug: 'app/pos-and-receipts' },
            { label: 'Federated Classroom', slug: 'app/classroom' },
            { label: 'Townsquare & Presence Flows', slug: 'app/townsquare-and-presence' },
          ],
        },
        {
          label: 'Admin Dashboard (/admin/)',
          items: [
            { label: 'Auth, Sessions & RBAC', slug: 'admin/auth-and-rbac' },
            { label: 'Module 1: Relay & Profile Config', slug: 'admin/module-relay-config' },
            { label: 'Module 2: Members & Invite Trees', slug: 'admin/module-members-and-invites' },
            { label: 'Module 3: Classroom & Progress', slug: 'admin/module-classroom-editor' },
            { label: 'Module 4: Opt-In LAN AI & MCP', slug: 'admin/module-ai-mcp' },
          ],
        },
        {
          label: 'Developers & Workshop AI',
          items: [
            { label: 'Workspace & FFI Architecture', slug: 'developers/workspace-and-ffi' },
            { label: 'Blast-Radius Tiers & Security', slug: 'developers/tiers-and-security' },
            { label: 'Building Workshop AI', slug: 'developers/workshop-ai' },
            { label: 'Local Build, Test & Releases', slug: 'developers/build-and-test' },
          ],
        },
        {
          label: 'Protocol & Reference',
          items: [
            { label: 'Community Relay & Admission', slug: 'reference/relay-and-admission' },
            { label: 'Nostr NIPs & Event Kinds', slug: 'reference/nostr-nips-and-kinds' },
            { label: 'Blossom Media & PDF Sanitizer', slug: 'reference/blossom-and-pdf' },
            { label: 'Feature Flags & Env Reference', slug: 'reference/feature-flags-and-env' },
            { label: 'Error Codes & Redaction', slug: 'reference/error-codes-and-redaction' },
            { label: 'AI & LLM Mirrors (llms.txt)', slug: 'reference/llms-mirrors' },
          ],
        },
      ],
    }),
  ],
});
