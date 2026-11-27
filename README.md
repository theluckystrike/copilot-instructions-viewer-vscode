# Copilot & AI Prompt Inspector for VS Code

Inspect `copilot-instructions.md`, `*.instructions.md`, `*.prompt.md` and `.windsurfrules` files in VS Code without sending prompts to any cloud API or installing external tools. Growing team prompt files often hide conflicting coding rules, duplicated directives, oversized token budgets, pasted secrets, unreviewed external URLs or hidden prompt-injection comments. This extension parses instruction and prompt files locally in plain JavaScript with zero network or AI API calls.

![Copilot & AI Prompt Inspector showing frontmatter applyTo globs, section token budgets, parsed directives and static security findings](images/screenshot.png)

## What it opens

- `copilot-instructions.md` and `.github/copilot-instructions.md`.
- Any `*.instructions.md` and `*.prompt.md` file.
- `.windsurfrules` files.
- Any matching file via the Command Palette or Explorer context menu (Open in Copilot & AI Prompt Inspector).
- Nothing to install, no AI API key required, no cloud or network calls.

## The free part

- Frontmatter `applyTo` glob explorer: extracts YAML frontmatter keys (`applyTo`, `mode`, `description`, `model`, `tools`) and splits comma- or list-separated file globs at the top of the view.
- Section and rule breakdown: lists every heading and directive rule with line number, constraint level (`MUST`, `NEVER`, `SHOULD`, `INFO`), estimated token count and risk badge.
- Estimated token budget: computes total characters, words and estimated tokens per section and flags bloated prompt files before they crowd out context windows.
- Duplicate and conflicting directive detector: catches repeated rules and direct contradictions (such as `always use semicolons` paired with `never use semicolons`, or `use tabs` paired with `use spaces`).
- Secret, URL and prompt-injection warnings: flags hardcoded tokens or keys, outbound HTTP/HTTPS URLs and hidden HTML comments or override phrases (`ignore previous instructions`, `curl ... | sh`).

## The Pro tools, with 1 free try

Pro adds the team audit, file diff and normalized spec export steps: generate a Markdown team AI-instruction and token-budget audit for one file or a folder, compare two instruction or prompt files in Markdown for `applyTo` glob, token and directive deltas, or export a normalized Markdown and CSV team instructions inventory locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a long `.instructions.md` or `.windsurfrules` file in plain text makes it easy to miss a duplicate rule buried three sections down, a conflicting formatting requirement, an accidental API token or a hidden comment override. A local inspector puts the `applyTo` globs, token budget, rule list and static findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-copilot-instructions-viewer/](https://vscode.zovo.one/extensions/zovo-copilot-instructions-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
