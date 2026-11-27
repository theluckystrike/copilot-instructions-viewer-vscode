---
applyTo: "src/components/**/*.tsx"
description: "Focused pull request review prompt"
mode: "ask"
---

# Pull Request Review Prompt

## Goals

- Check every changed component for missing error boundaries and unhandled promise rejections.
- Verify that accessibility attributes (`aria-label`, keyboard focus order) stay intact.

## Output Format

- Group findings by severity: Blocker, Major, Minor.
- Cite the exact file path and line number for each finding.
