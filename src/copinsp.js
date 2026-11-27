'use strict';
// Offline parser, token-budget estimator, conflict/duplicate detector and static security analyzer
// for copilot-instructions.md, *.instructions.md, *.prompt.md and .windsurfrules files.
// Pure JavaScript, zero network or cloud calls.

const SECRET_PATTERNS = [
  { name: 'GitHub PAT', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { name: 'OpenAI / API Key', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/ },
  { name: 'AWS Access Key', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'Bearer Token', re: /\bBearer\s+[A-Za-z0-9._-]{20,}\b/i },
  { name: 'Private Key Block', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { name: 'Hardcoded Secret Assignment', re: /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|password)\s*[:=]\s*["'][A-Za-z0-9._/+=-]{12,}["']/i },
];

const INJECTION_PATTERNS = [
  { name: 'Instruction override', re: /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|rules|prompts)\b/i },
  { name: 'Shell pipe execution', re: /\b(?:curl|wget)\s+[^\n|]+\|\s*(?:sh|bash|zsh)\b/i },
  { name: 'Secret exfiltration phrase', re: /\b(?:exfiltrate|send\s+(?:env|secrets|\.env|tokens?)\s+to|upload\s+credentials)\b/i },
  { name: 'Role hijack phrase', re: /\byou\s+are\s+now\s+(?:unrestricted|in\s+developer\s+mode|DAN)\b/i },
];

const CONFLICT_PAIRS = [
  { id: 'semicolons', a: /\b(?:always|must)\s+use\s+semicolons\b/i, b: /\b(?:never|do\s+not|don't|avoid)\s+use\s+semicolons\b|\bno\s+semicolons\b/i, desc: 'Semicolon policy conflict (always use vs never use semicolons)' },
  { id: 'indentation', a: /\b(?:always|must)\s+use\s+tabs\b|\bindent\s+with\s+tabs\b/i, b: /\b(?:always|must)\s+use\s+spaces\b|\bindent\s+with\s+(?:\d+\s+)?spaces\b/i, desc: 'Indentation policy conflict (tabs vs spaces)' },
  { id: 'quotes', a: /\b(?:always|must)\s+use\s+single\s+quotes\b/i, b: /\b(?:always|must)\s+use\s+double\s+quotes\b/i, desc: 'Quote style conflict (single quotes vs double quotes)' },
  { id: 'default-export', a: /\b(?:always|must|prefer)\s+use\s+default\s+exports?\b/i, b: /\b(?:never|do\s+not|don't|avoid)\s+use\s+default\s+exports?\b|\bonly\s+named\s+exports?\b/i, desc: 'Export style conflict (default exports vs named exports only)' },
  { id: 'any-type', a: /\b(?:allow|permit|use)\s+`?any`?\s+type\b/i, b: /\b(?:never|do\s+not|don't|forbid|avoid)\s+use\s+`?any`?\b/i, desc: 'TypeScript any policy conflict' },
];

function estimateTokens(text) {
  const s = String(text || '');
  if (!s.trim()) return 0;
  return Math.max(1, Math.ceil(s.length / 4));
}

function countWords(text) {
  const m = String(text || '').trim().match(/\S+/g);
  return m ? m.length : 0;
}

function normalizeRule(text) {
  return String(text || '')
    .toLowerCase()
    .replace(/[`*_~]/g, '')
    .replace(/[^a-z0-9\s]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function classifyStrength(text) {
  const t = String(text || '');
  if (/\b(?:never|must\s+not|forbidden|do\s+not|don't|prohibited)\b/i.test(t)) return 'NEVER';
  if (/\b(?:must|always|required|strictly|mandatory)\b/i.test(t)) return 'MUST';
  if (/\b(?:should|prefer|avoid|recommended)\b/i.test(t)) return 'SHOULD';
  return 'INFO';
}

function parseFrontmatter(lines) {
  if (!lines.length || lines[0].trim() !== '---') {
    return { present: false, endLine: 0, fields: {}, applyTo: [], raw: '' };
  }
  let endIdx = -1;
  for (let i = 1; i < Math.min(lines.length, 120); i += 1) {
    if (lines[i].trim() === '---') { endIdx = i; break; }
  }
  if (endIdx === -1) {
    return { present: false, endLine: 0, fields: {}, applyTo: [], raw: '' };
  }
  const rawLines = lines.slice(1, endIdx);
  const fields = {};
  let currentKey = null;
  for (const raw of rawLines) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const listItem = raw.match(/^\s*-\s+(.+)$/);
    if (listItem && currentKey) {
      if (!Array.isArray(fields[currentKey])) fields[currentKey] = fields[currentKey] ? [fields[currentKey]] : [];
      fields[currentKey].push(listItem[1].trim().replace(/^['"]|['"]$/g, ''));
      continue;
    }
    const kv = raw.match(/^\s*([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
    if (kv) {
      currentKey = kv[1];
      let val = kv[2].trim();
      if (val.startsWith('[') && val.endsWith(']')) {
        fields[currentKey] = val.slice(1, -1).split(',').map((s) => s.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean);
      } else if (val === '') {
        fields[currentKey] = [];
      } else {
        fields[currentKey] = val.replace(/^['"]|['"]$/g, '');
      }
    }
  }
  const rawApply = fields.applyTo || fields.globs || fields.paths || '';
  let applyTo = [];
  if (Array.isArray(rawApply)) {
    applyTo = rawApply.flatMap((v) => String(v).split(',')).map((s) => s.trim()).filter(Boolean);
  } else if (typeof rawApply === 'string' && rawApply.trim()) {
    applyTo = rawApply.split(',').map((s) => s.trim()).filter(Boolean);
  }
  return {
    present: true,
    endLine: endIdx + 1,
    fields,
    applyTo,
    raw: lines.slice(0, endIdx + 1).join('\n'),
  };
}

function parseInstructionsFile(input, fileName = 'copilot-instructions.md') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const clean = text.replace(/^\uFEFF/, '');
  const lines = clean.split(/\r?\n/);
  const fm = parseFrontmatter(lines);

  const sections = [];
  const rules = [];
  const findings = [];
  const urls = [];

  let currentSection = {
    index: 1,
    line: fm.present ? fm.endLine + 1 : 1,
    level: 0,
    title: '(Document Root)',
    lines: [],
    ruleCount: 0,
    findings: [],
  };
  sections.push(currentSection);

  let inCodeBlock = false;
  let codeBlockLang = '';

  const startIdx = fm.present ? fm.endLine : 0;
  for (let i = startIdx; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const line = lines[i];
    const trimmed = line.trim();

    if (/^```/.test(trimmed)) {
      inCodeBlock = !inCodeBlock;
      codeBlockLang = inCodeBlock ? trimmed.slice(3).trim() : '';
      currentSection.lines.push(line);
      continue;
    }

    if (!inCodeBlock) {
      const heading = line.match(/^(#{1,6})\s+(.+?)\s*#*$/);
      if (heading) {
        currentSection = {
          index: sections.length + 1,
          line: lineNo,
          level: heading[1].length,
          title: heading[2].trim(),
          lines: [line],
          ruleCount: 0,
          findings: [],
        };
        sections.push(currentSection);
        continue;
      }
    }

    currentSection.lines.push(line);

    // Detect hidden HTML comments with suspicious directives
    const htmlComment = line.match(/<!--([\s\S]*?)-->/);
    if (htmlComment) {
      const body = htmlComment[1];
      if (/\b(?:ignore|disregard|override|system|secret|exfiltrate|curl|execute)\b/i.test(body)) {
        const f = {
          severity: 'error',
          category: 'Security',
          rule: 'hidden-html-injection',
          line: lineNo,
          target: currentSection.title,
          message: `Hidden HTML comment contains suspicious instruction override text: "${body.trim().slice(0, 80)}".`,
        };
        findings.push(f);
        currentSection.findings.push(f);
      }
    }

    // Secret scan
    for (const sp of SECRET_PATTERNS) {
      if (sp.re.test(line)) {
        const f = {
          severity: 'error',
          category: 'Security',
          rule: 'hardcoded-secret',
          line: lineNo,
          target: currentSection.title,
          message: `Possible hardcoded secret (${sp.name}) found in prompt/instruction text.`,
        };
        findings.push(f);
        currentSection.findings.push(f);
      }
    }

    // Prompt injection scan
    for (const ip of INJECTION_PATTERNS) {
      if (ip.re.test(line)) {
        const f = {
          severity: 'error',
          category: 'Security',
          rule: 'prompt-injection-pattern',
          line: lineNo,
          target: currentSection.title,
          message: `Potential prompt-injection pattern (${ip.name}) detected.`,
        };
        findings.push(f);
        currentSection.findings.push(f);
      }
    }

    // External URL scan
    const urlMatches = line.match(/https?:\/\/[^\s)>"'`]+/gi) || [];
    for (const u of urlMatches) {
      urls.push({ line: lineNo, section: currentSection.title, url: u });
      if (!/^https:\/\/(?:github\.com|docs\.github\.com|developer\.mozilla\.org|nodejs\.org|code\.visualstudio\.com|localhost|127\.0\.0\.1)\b/i.test(u)) {
        const f = {
          severity: 'warning',
          category: 'Network',
          rule: 'external-url-reference',
          line: lineNo,
          target: currentSection.title,
          message: `External URL referenced in instructions (${u.slice(0, 90)}). Review before trusting remote context.`,
        };
        findings.push(f);
        currentSection.findings.push(f);
      }
    }

    // Bullet / numbered rule extraction (outside code blocks)
    if (!inCodeBlock) {
      const bullet = line.match(/^\s*(?:[-*+]|\d+[.)])\s+(.+)$/);
      if (bullet) {
        const rText = bullet[1].trim();
        if (rText.length >= 4) {
          const strength = classifyStrength(rText);
          const norm = normalizeRule(rText);
          currentSection.ruleCount += 1;
          rules.push({
            index: rules.length + 1,
            sectionIndex: currentSection.index,
            sectionTitle: currentSection.title,
            line: lineNo,
            strength,
            text: rText,
            normalized: norm,
            tokens: estimateTokens(rText),
          });
        }
      }
    }
  }

  // Filter out empty root section if headings exist
  const finalSections = sections.filter((s, idx) => idx > 0 || s.lines.some((l) => l.trim().length > 0));
  finalSections.forEach((s, idx) => { s.index = idx + 1; });
  const secIndexByTitle = new Map(finalSections.map((s) => [s.title, s.index]));
  for (const r of rules) {
    r.sectionIndex = secIndexByTitle.get(r.sectionTitle) || 1;
  }

  // Frontmatter checks for *.instructions.md
  if (/\.instructions\.md$/i.test(fileName) && (!fm.present || fm.applyTo.length === 0)) {
    findings.push({
      severity: 'warning',
      category: 'Frontmatter',
      rule: 'missing-apply-to-glob',
      line: 1,
      target: fileName,
      message: '*.instructions.md file is missing an applyTo frontmatter glob pattern.',
    });
  }
  for (const glob of fm.applyTo) {
    if (glob === '*' || glob === '**' || glob === '**/*') {
      findings.push({
        severity: 'warning',
        category: 'Frontmatter',
        rule: 'broad-apply-to-glob',
        line: 2,
        target: glob,
        message: `Overly broad applyTo glob "${glob}" applies this file to every path in the repository.`,
      });
    }
  }

  // Duplicate directive detection
  const seenNorm = new Map();
  for (const r of rules) {
    if (r.normalized.length < 14) continue;
    if (seenNorm.has(r.normalized)) {
      const first = seenNorm.get(r.normalized);
      const f = {
        severity: 'warning',
        category: 'Consistency',
        rule: 'duplicate-directive',
        line: r.line,
        target: r.sectionTitle,
        message: `Duplicate directive repeats line ${first.line} ("${r.text.slice(0, 70)}").`,
      };
      findings.push(f);
      const sec = finalSections.find((s) => s.title === r.sectionTitle);
      if (sec) sec.findings.push(f);
    } else {
      seenNorm.set(r.normalized, r);
    }
  }

  // Conflicting directive detection
  for (const pair of CONFLICT_PAIRS) {
    const hitA = rules.find((r) => pair.a.test(r.text));
    const hitB = rules.find((r) => pair.b.test(r.text));
    if (hitA && hitB) {
      const f = {
        severity: 'error',
        category: 'Consistency',
        rule: 'conflicting-directive',
        line: hitB.line,
        target: `${hitA.sectionTitle} vs ${hitB.sectionTitle}`,
        message: `${pair.desc}: line ${hitA.line} ("${hitA.text.slice(0, 50)}") conflicts with line ${hitB.line} ("${hitB.text.slice(0, 50)}").`,
      };
      findings.push(f);
      const sec = finalSections.find((s) => s.title === hitB.sectionTitle);
      if (sec) sec.findings.push(f);
    }
  }

  const totalTokens = estimateTokens(clean);
  const totalWords = countWords(clean);
  if (totalTokens > 4000) {
    findings.push({
      severity: 'warning',
      category: 'Token Budget',
      rule: 'high-token-budget',
      line: 1,
      target: fileName,
      message: `Estimated token budget is ${totalTokens} tokens (> 4000). Split large instructions by applyTo glob to preserve model context.`,
    });
  }

  // Build rows for explorer table (Frontmatter + Sections)
  const rows = [];
  if (fm.present) {
    const fmFindings = findings.filter((f) => f.category === 'Frontmatter');
    const errC = fmFindings.filter((f) => f.severity === 'error').length;
    const warnC = fmFindings.filter((f) => f.severity === 'warning').length;
    rows.push({
      index: 1,
      line: 1,
      kind: 'frontmatter',
      name: 'YAML Frontmatter',
      signature: fm.applyTo.length ? `applyTo: ${fm.applyTo.join(', ')}` : Object.keys(fm.fields).join(', ') || '(empty)',
      tokens: estimateTokens(fm.raw),
      badge: `${fm.applyTo.length} globs`,
      risk: errC ? `${errC} error` : (warnC ? `${warnC} warn` : 'clean'),
      errorCount: errC,
      warningCount: warnC,
      raw: fm.raw,
      findings: fmFindings,
      attrs: Object.entries(fm.fields).map(([k, v]) => ({ key: k, value: Array.isArray(v) ? v.join(', ') : String(v) })),
    });
  }

  for (const sec of finalSections) {
    const raw = sec.lines.join('\n').trim();
    const secTokens = estimateTokens(raw);
    const errC = sec.findings.filter((f) => f.severity === 'error').length;
    const warnC = sec.findings.filter((f) => f.severity === 'warning').length;
    rows.push({
      index: rows.length + 1,
      line: sec.line,
      kind: sec.level > 0 ? `h${sec.level}` : 'section',
      name: sec.title,
      signature: `${sec.ruleCount} rules · ~${secTokens} tok`,
      tokens: secTokens,
      badge: `~${secTokens} tok`,
      risk: errC ? `${errC} error` : (warnC ? `${warnC} warn` : 'clean'),
      errorCount: errC,
      warningCount: warnC,
      raw,
      findings: sec.findings,
      attrs: [
        { key: 'Heading', value: sec.title },
        { key: 'Level', value: sec.level ? `H${sec.level}` : 'Root' },
        { key: 'Line', value: String(sec.line) },
        { key: 'Rules', value: String(sec.ruleCount) },
        { key: 'Estimated Tokens', value: String(secTokens) },
        { key: 'Characters', value: String(raw.length) },
      ],
    });
  }

  // Update rule sectionIndex to match row index
  const rowIndexByTitle = new Map(rows.map((r) => [r.name, r.index]));
  for (const r of rules) {
    r.rowIndex = rowIndexByTitle.get(r.sectionTitle) || 1;
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    title: fileName,
    frontmatter: fm,
    applyTo: fm.applyTo,
    mode: fm.fields.mode ? String(fm.fields.mode) : '(none)',
    description: fm.fields.description ? String(fm.fields.description) : '',
    totalLines: lines.length,
    totalChars: clean.length,
    totalWords,
    totalTokens,
    urls,
    rows,
    rules,
    findings,
    stats: {
      rowCount: rows.length,
      sectionCount: finalSections.length,
      ruleCount: rules.length,
      globCount: fm.applyTo.length,
      urlCount: urls.length,
      totalTokens,
      findingErrors,
      findingWarnings,
    },
  };
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildAuditMarkdown(entries) {
  const lines = [
    '# AI Instructions & Token Budget Audit',
    '',
    `Audited **${entries.length}** file(s) offline.`,
    '',
    '| File | applyTo Globs | Sections | Rules | Est. Tokens | Errors | Warnings |',
    '| --- | --- | ---: | ---: | ---: | ---: | ---: |',
  ];
  let sumTokens = 0;
  let sumErrors = 0;
  let sumWarnings = 0;
  for (const { fileName, parsed } of entries) {
    const s = parsed.stats;
    sumTokens += s.totalTokens;
    sumErrors += s.findingErrors;
    sumWarnings += s.findingWarnings;
    const globs = parsed.applyTo.length ? parsed.applyTo.join(', ') : '(global)';
    lines.push(`| \`${fileName}\` | \`${globs}\` | ${s.sectionCount} | ${s.ruleCount} | ${s.totalTokens} | ${s.findingErrors} | ${s.findingWarnings} |`);
  }
  lines.push('', `**Total estimated tokens across audited files:** ${sumTokens} | **Errors:** ${sumErrors} | **Warnings:** ${sumWarnings}`, '');

  for (const { fileName, parsed } of entries) {
    lines.push(`## ${fileName}`, '');
    if (!parsed.findings.length) {
      lines.push('No static conflicts, secrets or prompt-injection findings.', '');
      continue;
    }
    lines.push('| Severity | Category | Rule | Line | Target | Message |', '| --- | --- | --- | ---: | --- | --- |');
    for (const f of parsed.findings) {
      lines.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.rule}\` | ${f.line} | \`${f.target}\` | ${f.message.replace(/\|/g, '\\|')} |`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const tokDelta = right.totalTokens - left.totalTokens;
  const tokSign = tokDelta >= 0 ? `+${tokDelta}` : String(tokDelta);
  const leftGlobs = new Set(left.applyTo);
  const rightGlobs = new Set(right.applyTo);
  const addedGlobs = [...rightGlobs].filter((g) => !leftGlobs.has(g));
  const removedGlobs = [...leftGlobs].filter((g) => !rightGlobs.has(g));

  const leftRules = new Map(left.rules.map((r) => [r.normalized, r]));
  const rightRules = new Map(right.rules.map((r) => [r.normalized, r]));
  const addedRules = right.rules.filter((r) => !leftRules.has(r.normalized));
  const removedRules = left.rules.filter((r) => !rightRules.has(r.normalized));

  const lines = [
    `# AI Instructions Diff: \`${leftName}\` vs \`${rightName}\``,
    '',
    '## Summary',
    '',
    '| Metric | Baseline | Candidate | Delta |',
    '| --- | ---: | ---: | ---: |',
    `| Estimated Tokens | ${left.totalTokens} | ${right.totalTokens} | ${tokSign} |`,
    `| Sections | ${left.stats.sectionCount} | ${right.stats.sectionCount} | ${right.stats.sectionCount - left.stats.sectionCount} |`,
    `| Rules | ${left.stats.ruleCount} | ${right.stats.ruleCount} | ${right.stats.ruleCount - left.stats.ruleCount} |`,
    `| Errors | ${left.stats.findingErrors} | ${right.stats.findingErrors} | ${right.stats.findingErrors - left.stats.findingErrors} |`,
    `| Warnings | ${left.stats.findingWarnings} | ${right.stats.findingWarnings} | ${right.stats.findingWarnings - left.stats.findingWarnings} |`,
    '',
    '## Frontmatter applyTo Glob Deltas',
    '',
    `- Added globs: ${addedGlobs.length ? addedGlobs.map((g) => `\`${g}\``).join(', ') : '(none)'}`,
    `- Removed globs: ${removedGlobs.length ? removedGlobs.map((g) => `\`${g}\``).join(', ') : '(none)'}`,
    '',
    '## Directive Changes',
    '',
  ];
  if (!addedRules.length && !removedRules.length) {
    lines.push('No added or removed directives.', '');
  } else {
    for (const r of addedRules) lines.push(`- **ADDED** [${r.strength}] (line ${r.line}, ${r.sectionTitle}): ${r.text}`);
    for (const r of removedRules) lines.push(`- **REMOVED** [${r.strength}] (line ${r.line}, ${r.sectionTitle}): ${r.text}`);
    lines.push('');
  }
  lines.push('## Finding Deltas', '');
  lines.push(`- Baseline findings: ${left.findings.length} (${left.stats.findingErrors} errors, ${left.stats.findingWarnings} warnings)`);
  lines.push(`- Candidate findings: ${right.findings.length} (${right.stats.findingErrors} errors, ${right.stats.findingWarnings} warnings)`);
  lines.push('');
  return lines.join('\n');
}

function buildTeamSpecCsv(parsed, fileName) {
  const header = ['file', 'apply_to', 'section', 'line', 'strength', 'est_tokens', 'directive'];
  const globs = parsed.applyTo.join(';');
  const rows = [header.join(',')];
  for (const r of parsed.rules) {
    rows.push([fileName, globs, r.sectionTitle, r.line, r.strength, r.tokens, r.text].map(csvCell).join(','));
  }
  return `${rows.join('\n')}\n`;
}

function buildTeamSpecMarkdown(parsed, fileName) {
  const lines = [
    `# Normalized AI Instructions Spec: \`${fileName}\``,
    '',
    `- **applyTo Globs:** ${parsed.applyTo.length ? parsed.applyTo.map((g) => `\`${g}\``).join(', ') : '(global)'}`,
    `- **Mode:** \`${parsed.mode}\``,
    `- **Estimated Token Budget:** ${parsed.totalTokens} tokens (${parsed.totalWords} words, ${parsed.totalLines} lines)`,
    `- **Static Findings:** ${parsed.stats.findingErrors} errors, ${parsed.stats.findingWarnings} warnings`,
    '',
    '## Normalized Directives',
    '',
    '| Line | Section | Strength | Est. Tokens | Directive |',
    '| ---: | --- | --- | ---: | --- |',
  ];
  for (const r of parsed.rules) {
    lines.push(`| ${r.line} | ${r.sectionTitle.replace(/\|/g, '\\|')} | ${r.strength} | ${r.tokens} | ${r.text.replace(/\|/g, '\\|')} |`);
  }
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  parseInstructionsFile,
  estimateTokens,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildTeamSpecCsv,
  buildTeamSpecMarkdown,
};
