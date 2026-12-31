#!/usr/bin/env node
/**
 * ADR-0006 §4.6 Deterministic Hermetic Documentation Mirror & LLM Index Generator.
 *
 * Emits bit-for-bit reproducible outputs into dist/:
 *  - dist/<slug>.md     Clean plain Markdown mirror for every documentation page
 *  - dist/llms.txt      Curated sorted index of all documentation pages
 *  - dist/llms-full.txt Complete concatenated Markdown corpus (zero build timestamps)
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CONTENT_DIR = path.join(ROOT, 'content', 'docs');
const DIST_DIR = path.join(ROOT, 'dist');

function walkSorted(dir) {
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name, 'en')
  );
  const results = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkSorted(full));
    } else if (/\.(md|mdx)$/i.test(entry.name)) {
      results.push(full);
    }
  }
  return results;
}

function parseFrontmatter(raw) {
  const normalized = raw.replace(/\r\n/g, '\n');
  const match = normalized.match(/^---\n([\s\S]*?)\n---\n([\s\S]*)$/);
  if (!match) {
    return { title: 'Untitled', description: '', body: normalized.trim() };
  }
  const fm = match[1];
  const body = match[2].trim();
  const titleMatch = fm.match(/^title:\s*(.+)$/m);
  const descMatch = fm.match(/^description:\s*(.+)$/m);
  const cleanScalar = (v) =>
    v ? v.trim().replace(/^['"]|['"]$/g, '') : '';
  return {
    title: cleanScalar(titleMatch?.[1]) || 'Untitled',
    description: cleanScalar(descMatch?.[1]),
    body,
  };
}

function stripMdxComponents(markdown) {
  return markdown
    .replace(/^import\s+.*?;?\s*$/gm, '')
    .replace(/\{\/\*[\s\S]*?\*\/\}/g, '')
    .replace(/<StatusBadge\s+kind="([^"]+)"(?:\s+label="([^"]+)")?\s*\/>/g, (_, kind, label) => {
      const text = label || kind;
      return `**[Status: ${text}]**`;
    })
    .replace(
      /<a\s+class="wiki-index-card"\s+href="([^"]+)">[\s\S]*?<StiftIcon\b[^>]*\/>\s*<span>([\s\S]*?)<\/span>[\s\S]*?<p>([\s\S]*?)<\/p>\s*<\/a>/g,
      (_, href, title, desc) =>
        `- [**${title.trim().replace(/&amp;/g, '&')}**](${href}): ${desc.trim().replace(/&amp;/g, '&')}`
    )
    .replace(/<StiftIcon\b[^>]*\/>/g, '')
    .replace(/<\/?(?:div|a|span|p)\b[^>]*>/g, '')
    .replace(/[ \t]+$/gm, '')
    .replace(/^\s+(-\s+\[\*\*)/gm, '$1')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function toSlug(filePath) {
  const rel = path.relative(CONTENT_DIR, filePath).replace(/\\/g, '/');
  const withoutExt = rel.replace(/\.(md|mdx)$/i, '');
  if (withoutExt === 'index') return 'index';
  return withoutExt.replace(/\/index$/, '');
}

const SECTION_ORDER = [
  'index',
  'overview',
  'self-hosting',
  'app',
  'admin',
  'developers',
  'reference',
];

function sectionKey(slug) {
  if (slug === 'index') return 'index';
  return slug.split('/')[0];
}

function comparePages(a, b) {
  const sa = SECTION_ORDER.indexOf(sectionKey(a.slug));
  const sb = SECTION_ORDER.indexOf(sectionKey(b.slug));
  const rankA = sa === -1 ? 99 : sa;
  const rankB = sb === -1 ? 99 : sb;
  if (rankA !== rankB) return rankA - rankB;
  return a.slug.localeCompare(b.slug, 'en');
}

function main() {
  if (!fs.existsSync(DIST_DIR)) {
    throw new Error(`dist/ not found at ${DIST_DIR}. Run astro build first.`);
  }

  const files = walkSorted(CONTENT_DIR);
  const pages = files
    .map((filePath) => {
      const raw = fs.readFileSync(filePath, 'utf-8');
      const { title, description, body } = parseFrontmatter(raw);
      const slug = toSlug(filePath);
      const cleanBody = stripMdxComponents(body);
      return { slug, title, description, cleanBody };
    })
    .sort(comparePages);

  // 1. Write deterministic per-page .md mirrors into dist/
  for (const page of pages) {
    const mirrorPath = path.join(DIST_DIR, `${page.slug}.md`);
    fs.mkdirSync(path.dirname(mirrorPath), { recursive: true });
    const mirrorContent = [
      `# ${page.title}`,
      page.description ? `\n> ${page.description}` : '',
      `\n${page.cleanBody}\n`,
    ].join('\n');
    fs.writeFileSync(mirrorPath, mirrorContent.replace(/\r\n/g, '\n'), 'utf-8');
  }

  // 2. Write deterministic /llms.txt index
  const llmsLines = [
    '# Kijiji Technical Documentation',
    '',
    '> Self-hosting runbooks, Kijiji Flutter app internals, Admin Dashboard (/admin/),',
    '> Workshop AI developer boundaries, and Nostr/Spark/Blossom protocol reference.',
    '',
    'Full concatenated corpus: `/llms-full.txt`',
    '',
  ];

  const grouped = new Map();
  for (const page of pages) {
    const key = sectionKey(page.slug);
    if (!grouped.has(key)) grouped.set(key, []);
    grouped.get(key).push(page);
  }

  const sectionLabels = {
    index: 'Home',
    overview: 'Overview',
    'self-hosting': 'Self-Hosting',
    app: 'The Kijiji App',
    admin: 'Admin Dashboard (/admin/)',
    developers: 'Developers & Workshop AI',
    reference: 'Protocol & Reference',
  };

  for (const [key, sectionPages] of grouped.entries()) {
    llmsLines.push(`## ${sectionLabels[key] || key}`);
    llmsLines.push('');
    for (const p of sectionPages) {
      const mdUrl = `/${p.slug}.md`;
      const descPart = p.description ? `: ${p.description}` : '';
      llmsLines.push(`- [${p.title}](${mdUrl})${descPart}`);
    }
    llmsLines.push('');
  }

  fs.writeFileSync(path.join(DIST_DIR, 'llms.txt'), llmsLines.join('\n'), 'utf-8');

  // 3. Write deterministic /llms-full.txt corpus
  const fullParts = [
    '# Kijiji Technical Documentation — Complete Corpus',
    '',
    'Deterministic offline export generated from docs-site/content/docs/.',
    '',
  ];

  for (const p of pages) {
    fullParts.push('---');
    fullParts.push('');
    fullParts.push(`## ${p.title} (/${p.slug}.md)`);
    if (p.description) {
      fullParts.push('');
      fullParts.push(`> ${p.description}`);
    }
    fullParts.push('');
    fullParts.push(p.cleanBody);
    fullParts.push('');
  }

  fs.writeFileSync(path.join(DIST_DIR, 'llms-full.txt'), fullParts.join('\n'), 'utf-8');

  console.log(
    `Generated ${pages.length} .md mirrors, dist/llms.txt, and dist/llms-full.txt (bit-for-bit deterministic).`
  );
}

main();
