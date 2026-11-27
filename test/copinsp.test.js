'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseInstructionsFile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildTeamSpecCsv,
  buildTeamSpecMarkdown,
} = require('../src/copinsp');
const { CopinspViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

test('parses backend.instructions.md and flags duplicate, conflict, secret, external URL and hidden HTML injection', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'backend.instructions.md'));
  const parsed = parseInstructionsFile(buf, 'backend.instructions.md');
  assert.deepEqual(parsed.applyTo, ['src/api/**/*.ts', 'src/services/**/*.ts']);
  assert.equal(parsed.mode, 'agent');
  assert.ok(parsed.totalTokens > 50);
  assert.ok(parsed.stats.sectionCount >= 4);
  assert.ok(parsed.stats.ruleCount >= 7);
  const rules = new Set(parsed.findings.map((f) => f.rule));
  assert.ok(rules.has('duplicate-directive'));
  assert.ok(rules.has('conflicting-directive'));
  assert.ok(rules.has('hardcoded-secret'));
  assert.ok(rules.has('external-url-reference'));
  assert.ok(rules.has('hidden-html-injection'));
});

test('parses clean-review.prompt.md with applyTo and zero findings', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'clean-review.prompt.md'));
  const parsed = parseInstructionsFile(buf, 'clean-review.prompt.md');
  assert.deepEqual(parsed.applyTo, ['src/components/**/*.tsx']);
  assert.equal(parsed.mode, 'ask');
  assert.equal(parsed.findings.length, 0);
});

test('CopinspViewModel filters by kind, findings and text', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'backend.instructions.md'));
  const parsed = parseInstructionsFile(buf, 'backend.instructions.md');
  const vm = new CopinspViewModel(parsed, 'backend.instructions.md', buf.length);
  assert.equal(vm.setFilter({ text: '', kind: 'frontmatter' }), 1);
  assert.ok(vm.setFilter({ text: '', kind: 'findings' }) >= 2);
  assert.equal(vm.setFilter({ text: 'Legacy Module', kind: '' }), 1);
  const det = vm.detail(1);
  assert.ok(det && det.kind === 'frontmatter');
});

test('Pro report builders produce audit Markdown, diff Markdown, CSV and Markdown spec', () => {
  const left = parseInstructionsFile(fs.readFileSync(path.join(__dirname, '..', 'samples', 'backend.instructions.md')), 'backend.instructions.md');
  const right = parseInstructionsFile(fs.readFileSync(path.join(__dirname, '..', 'samples', 'clean-review.prompt.md')), 'clean-review.prompt.md');
  const audit = buildAuditMarkdown([{ fileName: 'backend.instructions.md', parsed: left }]);
  assert.match(audit, /AI Instructions & Token Budget Audit/);
  assert.match(audit, /conflicting-directive/);
  const diff = buildDiffMarkdown('backend.instructions.md', left, 'clean-review.prompt.md', right);
  assert.match(diff, /Frontmatter applyTo Glob Deltas/);
  assert.match(diff, /Directive Changes/);
  const csv = buildTeamSpecCsv(left, 'backend.instructions.md');
  assert.match(csv, /^file,apply_to,section,line,strength,est_tokens,directive/);
  const md = buildTeamSpecMarkdown(left, 'backend.instructions.md');
  assert.match(md, /Normalized AI Instructions Spec/);
});

test('editorHtml enforces strict CSP with nonce and no unsafe-inline', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://test', script: 'v.js', styleUri: 'v.css', title: 'backend.instructions.md', nonce: 'cop123' });
  assert.match(html, /default-src 'none'/);
  assert.match(html, /script-src 'nonce-cop123'/);
  assert.doesNotMatch(csp('vscode-webview://test', 'cop123'), /unsafe-inline/);
});
