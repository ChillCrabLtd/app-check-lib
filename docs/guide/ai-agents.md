# Skill for AI agents

The repository includes an **agent skill**: instructions that teach an AI coding agent (Claude Code, and other agents that read skills or `AGENTS.md`) how to integrate this library correctly, in your codebase, without guessing the API.

## What the skill does

When you ask your agent something like *"protect our API with app attestation"* or *"add App Attest to the iOS app"*, the skill makes it:

1. **Look before it writes:** your framework, how many server instances you run (to pick a store), which platforms you ship, how your Android app is distributed (to pick Play Integrity or key attestation), and whether a proxy rewrites `Host`.
2. **Use the real API:** it reads the option docs and examples from the installed package (`dist/index.d.mts`, `examples/`) instead of inventing them.
3. **Wire both sides:** the configuration, a shared store with an atomic `add`, the exchange routes, the API middleware, and the reference Swift and Kotlin clients.
4. **Avoid the classic mistakes:** parsing the body before the proof check, booleans from env vars given as strings, debug tokens in production, two Android flows at once, `hardwareKey` without `attestKey = true`.
5. **Debug with reasons, not by weakening checks:** it reads `event.reason`, maps error codes to fixes, and smoke-tests with a debug token.

```text
skills/chillcrab-app-check/
├── SKILL.md                      workflow and rules
└── references/
    ├── backend.md                configuration, stores (Redis, SQL), Express, Hono, Fastify, Workers
    ├── clients.md                iOS and Android clients, Play Console steps
    └── troubleshooting.md        error codes, rejection reasons, smoke test, production checklist
```

## Install it

The skill lives in the GitHub repository, not in the npm package, so installing the library stays light. Download it once into your project:

::: code-group

```bash [Claude Code (project)]
git clone --depth 1 https://github.com/ChillCrabLtd/app-check-lib.git /tmp/app-check-lib
mkdir -p .claude/skills
cp -R /tmp/app-check-lib/skills/chillcrab-app-check .claude/skills/
rm -rf /tmp/app-check-lib
```

```bash [Claude Code (all projects)]
git clone --depth 1 https://github.com/ChillCrabLtd/app-check-lib.git /tmp/app-check-lib
mkdir -p ~/.claude/skills
cp -R /tmp/app-check-lib/skills/chillcrab-app-check ~/.claude/skills/
rm -rf /tmp/app-check-lib
```

:::

This takes the skill from `main`, written for the latest release. To match an older library version, add `--branch v<version>` to `git clone` (for example `--branch v1.2.0`).

Commit `.claude/skills/chillcrab-app-check` so everyone on the team, and your CI agents, get it. Download it again after upgrading the library.

The skill reads the API itself from the installed package (`node_modules/@chillcrab/app-check/dist/index.d.mts` and `examples/`), so the library must be installed in the project.

### Other agents

Agents that do not load skills still read project instructions. Copy the `chillcrab-app-check` folder anywhere in your repository (for example `docs/agents/`) and add a line to your `AGENTS.md` (or the agent's equivalent):

```markdown
- Before working on app attestation (@chillcrab/app-check, App Attest, Play Integrity, X-App-Check),
  read docs/agents/chillcrab-app-check/SKILL.md and follow it.
```

## Use it

Ask in your own words; the skill is picked up from what you ask:

- "Protect our Express API so only our iOS and Android apps can call it."
- "Add App Attest to the iOS app and verify it on the backend."
- "We run 4 instances behind a load balancer with Redis — set up app check."
- "Requests fail with `proof_invalid` behind Cloudflare, why?"
- "Our Android app is also on Huawei AppGallery. Which attestation should we use?"

Review what the agent changes like any other change, in particular the production configuration: the [production checklist](./production#production-checklist) applies whoever wrote the code.

## Read the skill

- [SKILL.md](https://github.com/ChillCrabLtd/app-check-lib/blob/main/skills/chillcrab-app-check/SKILL.md)
- [references/backend.md](https://github.com/ChillCrabLtd/app-check-lib/blob/main/skills/chillcrab-app-check/references/backend.md)
- [references/clients.md](https://github.com/ChillCrabLtd/app-check-lib/blob/main/skills/chillcrab-app-check/references/clients.md)
- [references/troubleshooting.md](https://github.com/ChillCrabLtd/app-check-lib/blob/main/skills/chillcrab-app-check/references/troubleshooting.md)
