# Agent file formats memscan writes and reads

`memscan sync` writes approved memory in each agent's own format, and `memscan capture` reads what agents saved locally. Both depend on vendor behaviour that changes. This page records what the adapters in `src/memscan/memory/render.py` and the readers in `src/memscan/memory/capture.py` assume, and the vendor page each assumption came from, so they can be re-checked. All pages were read on 2026-12-10.

## Where memory is written

| Adapter | Assumption | Source |
|---|---|---|
| `agents-md` | `AGENTS.md` is plain Markdown with no front matter, read at the repository root and per directory. Codex reads one file per directory from the git root down to the working directory, and caps the combined size at 32 KiB by default. | [learn.chatgpt.com: AGENTS.md](https://learn.chatgpt.com/docs/agent-configuration/agents-md), [agents.md](https://agents.md) |
| `claude` | Every `.md` under `.claude/rules/` loads as project memory. A rule is path-scoped by a `paths:` front matter key holding a YAML list of globs. A YAML error silently makes the rule always-on. Rules are cut at 40,000 characters. | [code.claude.com: memory](https://code.claude.com/docs/en/memory) |
| `claude` | Since 2.1.277 Claude Code reads `AGENTS.md` itself, by default only when there is no `CLAUDE.md`, `.claude/CLAUDE.md` or `CLAUDE.local.md`. `.claude/rules/` loads either way. A `CLAUDE.md` whose line is `@AGENTS.md` imports the root file. | [code.claude.com: memory](https://code.claude.com/docs/en/memory) |
| `cursor` | The editor reads `.cursor/rules/**/*.mdc`. Front matter keys: `description`, `globs` (one comma-separated string) and `alwaysApply`. It also reads `AGENTS.md`. | [docs.grok.com: rules](https://docs.grok.com/build/agents-window/rules) |
| `copilot` | `.github/instructions/**/NAME.instructions.md` with `applyTo:` as one quoted, comma-separated string of globs. Copilot also reads `AGENTS.md`. | [docs.github.com: repository instructions](https://docs.github.com/en/copilot/how-tos/configure-custom-instructions/add-repository-instructions) |
| `gemini` | `GEMINI.md` is read hierarchically. `AGENTS.md` is read only when `context.fileName` in `.gemini/settings.json` names it. | [gemini-cli: GEMINI.md](https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/gemini-md.md) |
| `windsurf` | Rules live in `.devin/rules/*.md`; `.windsurf/rules/*.md` still loads. Front matter: `trigger` (`always_on`, `glob`, and others) and `globs`, shown as one quoted pattern. Files are limited to 12,000 characters. It also reads `AGENTS.md` and `.cursor/rules`. | [docs.devin.ai: customizations](https://docs.devin.ai/desktop/devin-local/customizations), [rules](https://docs.devin.ai/cli/extensibility/rules) |
| `cline` | `.clinerules/*.md`; no front matter means always active; `paths:` holds a YAML list of globs. It also reads `AGENTS.md`. | [docs.cline.bot: rules](https://docs.cline.bot/customization/cline-rules) |
| `kiro` | `.kiro/steering/*.md`; front matter must be the first bytes of the file; `inclusion: always` or `inclusion: fileMatch` with `fileMatchPattern` as a string or an array. It also reads `AGENTS.md`. | [kiro.dev: steering](https://kiro.dev/docs/steering/) |

Because Cursor, Copilot, Devin, Cline and Kiro all read `AGENTS.md`, their own adapters write only memory restricted to them when `agents-md` is also configured. `render.carriers()` holds that logic.

Not verified: the syntax for several globs in one Windsurf/Devin rule (memscan writes one file per glob instead), and whether Cline or Kiro read rule files in subdirectories (memscan writes none).

## Where captured memory is read from

| Source | Assumption | Source |
|---|---|---|
| `claude` | Auto memory is in `~/.claude/projects/<project>/memory/`. `<project>` is the repository path with every non-alphanumeric character replaced by `-`, cut at 200 characters with a hash appended. `MEMORY.md` is an index; each other file is one memory, and its front matter `type` is `user`, `feedback`, `project` or `reference`. | [code.claude.com: memory](https://code.claude.com/docs/en/memory), [sessions](https://code.claude.com/docs/en/sessions) |
| `gemini` | Private project notes are in `~/.gemini/tmp/<slug>/memory/`, and each `<slug>` directory has a `.project_root` file naming its project. Versions before 0.50 appended to `~/.gemini/GEMINI.md` under `## Gemini Added Memories`. | [gemini-cli source: storage.ts, memoryTool.ts](https://github.com/google-gemini/gemini-cli/tree/main/packages/core/src) |
| `codex` | Generated memory, off by default, is in `$CODEX_HOME/memories_v2/` or `memories/`. The files are written by a model from templates, so only bullet points are taken. | [openai/codex: memories](https://github.com/openai/codex/tree/main/codex-rs/memories) |
| JSON Lines | The MCP reference memory server stores `{"type":"entity","name","entityType","observations"}` and `{"type":"relation","from","to","relationType"}` lines. | [modelcontextprotocol/servers: memory](https://github.com/modelcontextprotocol/servers/blob/main/src/memory/README.md) |
| JSON | Mem0's list call returns `{count, next, previous, results: [{id, memory, created_at, ...}]}`. Zep's edge and episode lists return `items` with the text in `fact` or `content`. | [docs.mem0.ai](https://docs.mem0.ai/api-reference/memory/get-memories), [help.getzep.com](https://help.getzep.com/v4/sdk-reference/graph/edge/list) |

Not readable: Cursor and Copilot keep learned memory in their own services, and Windsurf's on-disk memory location is undocumented. Export from the vendor and use `memscan capture --from FILE`.
