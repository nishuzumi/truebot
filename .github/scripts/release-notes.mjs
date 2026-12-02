#!/usr/bin/env node
// Usage: node .github/scripts/release-notes.mjs <tag> <notes-file>
// Writes the CHANGELOG section for <tag> (plus container image list) to <notes-file>;
// writes an empty file when no section exists.
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

const [tag, notesFile] = process.argv.slice(2);
if (!tag || !notesFile) {
  console.error('usage: release-notes.mjs <tag> <notes-file>');
  process.exit(2);
}

const version = tag.replace(/^v/, '');
const escaped = version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const heading = new RegExp(`^##\\s+(?:\\[v?${escaped}\\]|v?${escaped}(?=\\s|$))`);

function extract(changelog) {
  const lines = changelog.split(/\r?\n/);
  const start = lines.findIndex(line => heading.test(line));
  if (start === -1) return '';
  const body = [];
  for (let i = start + 1; i < lines.length; i++) {
    if (/^##\s+/.test(lines[i]) || /^\[[^\]]+\]:\s*https?:\/\//.test(lines[i])) break;
    body.push(lines[i]);
  }
  return body.join('\n').trim();
}

let section = existsSync('CHANGELOG.md') ? extract(readFileSync('CHANGELOG.md', 'utf8')) : '';
if (!section) {
  try {
    section = extract(execFileSync('git', ['show', `${tag}:CHANGELOG.md`], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }));
  } catch {
    // Tag has no CHANGELOG.md.
  }
}

let notes = '';
if (section) {
  const owner = (process.env.GITHUB_REPOSITORY || 'nishuzumi/truebot').split('/')[0].toLowerCase();
  const control = `ghcr.io/${owner}/truebot-control:${tag}`;
  const suffix = section.includes(control) ? '' : [
    '',
    '### Container Images (`linux/amd64`, `linux/arm64`)',
    '',
    `- \`${control}\``,
    `- \`ghcr.io/${owner}/truebot-gateway:${tag}\``,
  ].join('\n');
  notes = `${section}${suffix}\n`;
}
writeFileSync(notesFile, notes);
