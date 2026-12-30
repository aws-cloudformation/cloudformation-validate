---
inclusion: manual
---

# Project setup for Kiro, Claude Code and Codex

Start a trusted client session in the repository root. The shared entry point is `AGENTS.md`. The four canonical
skills live in `.kiro/skills/`. Edit those directories to change the authoring, implementation or review workflow.
Change a client-specific agent definition when its tool access or startup context needs to change.

| Client | How this project loads guidance | How to start the reviewer |
| --- | --- | --- |
| Kiro | The default agent discovers root `AGENTS.md` and project steering. Short universal rules load always. Longer steering files use task descriptions or manual inclusion. The custom agent declares its own resources in `.kiro/agents/pr-reviewer.json`. | From the root run `kiro-cli agent validate --path .kiro/agents/pr-reviewer.json`, then `kiro-cli chat --agent pr-reviewer`. |
| Claude Code | `CLAUDE.md` imports `@AGENTS.md`. Individual project skill directories in `.claude/skills/` link to the canonical skills. The reviewer preloads `pr-reviewing` and has `Bash` for verification. | Run `claude --agent pr-reviewer`, or ask Claude to use the project `pr-reviewer` subagent. Use `/memory` to inspect loaded instructions. |
| Codex | Codex reads `AGENTS.md` from the project root down to the launch directory. Project skills in `.agents/skills/` link to the same sources. `.codex/agents/pr-reviewer.toml` defines the named subagent. | Ask Codex to use the `pr-reviewer` subagent. It inherits the parent session's sandbox, network and approval settings. |

In any client, give the reviewer a pull request URL or number, a branch or commit range, an individual commit,
or local changes such as “review my staged changes.”

On a checkout that cannot materialize Git symlinks, read the canonical skill paths named in `AGENTS.md` directly.
For live rule verification the session needs an available shell, AWS CLI, network and the operator's sandbox grant.
The review workflow defines the permitted purpose. Client permissions and AWS IAM govern actual execution.

## Coding with these clients

- Give the agent an observable outcome, relevant files or fixture, constraints and a check it can run. In this
  project a rule task might specify “emit exactly one finding on the bad template, preserve the valid control and
  show equivalent diagnostics on all three engines.” [Codex best practices](https://learn.chatgpt.com/guides/best-practices)
- For a bug, provide the reproduction, expected result and existing behavior to preserve. For a complex feature,
  turn the acceptance criteria and affected architecture into testable tasks before implementation.
  [Kiro spec guidance](https://kiro.dev/docs/specs/best-practices/)
- Keep always-loaded instructions short. Put recurring procedures in skills and give the agent a command
  that exercises the outcome. Configure the tools a role needs through its client definition.
  [Claude Code best practices](https://code.claude.com/docs/en/best-practices)

## Maintainer references

- [Kiro steering](https://kiro.dev/docs/steering/) · [Custom agent configuration](https://kiro.dev/docs/custom-agents/configuration-reference/) · [Skill discovery](https://kiro.dev/docs/skills/)
- [Claude Code memory and imports](https://code.claude.com/docs/en/memory) · [Subagents](https://code.claude.com/docs/en/sub-agents) · [Skills](https://code.claude.com/docs/en/skills)
- [Codex instruction discovery](https://learn.chatgpt.com/docs/agent-configuration/agents-md) · [Subagents](https://learn.chatgpt.com/docs/agent-configuration/subagents) · [Skills](https://learn.chatgpt.com/docs/build-skills)
