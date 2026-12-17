# CLAUDE.md: stealth-receive

`@ephmoney/stealth-receive`: zero-backend ERC-5564 / ERC-6538 stealth receiving for wallets and agents, plus ERC-8441 scheme 3 (hybrid ML-KEM-768 + secp256k1) and the ERC-8441 registry commitment.

## Layout
- `src/`: library source (TypeScript, ESM). `src/pq/` holds the post-quantum (ML-KEM-768) parts, exported as `@ephmoney/stealth-receive/pq`.
- `test/`: `node:test` suites at the top level; `test/pq/` and `test/conformance/` run under vitest.
- `test/pq/commitments-live.test.ts`: read-only Sepolia RPC check; skipped with `SKIP_LIVE=1`.
- `test/conformance/`: runs the erc8441-ts conformance suite if `erc8441-ts` is checked out next to this repo (or `ERC8441_TS_DIR` is set); otherwise skipped.
- `docs/`, `README.md`, `INTEGRATION.md`, `SOUNDNESS.md`, `SECURITY.md`.

## Commands
```bash
npm ci                 # install (Node >= 18, CI uses Node 22)
npm run typecheck      # tsc --noEmit
npm run test:offline   # SKIP_LIVE=1 npm test  (node:test + vitest, no network)
npm test               # same, plus the live Sepolia read
npm run build          # tsc -> dist/
```

CI (`.github/workflows/ci.yml`) runs typecheck, `npm run test:offline`, build and the README examples (`npm run check:readme`, no network) on every pull request and on pushes to `main`.

## Hard rules for AI contributors (Claude Code, Codex, review bots, hired devs)

1. Work ONLY on a branch named `claude/<topic>` (or another feature branch you were told to use). Open **Draft PRs** only, targeting `main`.
2. EVERY PR must pass `npm run typecheck && npm run test:offline && npm run build` locally before you push. Paste the result summary in the PR description.
3. NEVER push to `main` or `mainnet-kit`, and never force-push shared branches.
4. NEVER merge PRs. Merging is done by the owner (Sirius) only.
5. NEVER deploy to production (no npm publish, no site deploy, no contract deploy, no broadcast scripts).
6. NEVER commit secrets: private keys, keystores, mnemonics, RPC URLs with API keys, `.env` files, tokens. Use throwaway keys generated inside tests only.
7. NEVER touch mainnet contracts or send transactions to a public network without explicit owner approval.
8. Keep changes small and focused; do not reformat or refactor unrelated code. Describe what changed and why in the PR.

## Task queue

`TASKS.md` holds a prioritized list of small engineering tasks for the scheduled Claude Code runs (`grokbotrun`).

1. Each run takes the top task in `TASKS.md` whose status is `open`. Skip tasks that are `in progress (PR #n)`, `done` or `blocked`. If an open Draft PR already covers that task, skip it and take the next open task.
2. One task per run and one task per Draft PR. Work on branch `claude/<task-id>-<slug>` (for example `claude/t1-some-short-slug`), open the Draft PR against `main`.
3. In the same Draft PR, set that task's status in `TASKS.md` to `in progress (PR #n)`. If the PR number is not known before the first push, open the Draft PR, then push the status update to the same branch.
4. Run the acceptance checks listed for the task and the checks required above (`npm run typecheck && npm run test:offline && npm run build`). Paste the result summary in the PR description.
5. Never merge, never push to `main`, never force-push, never deploy or publish.
6. If the task is blocked, write the blocker under that task in `TASKS.md` in the Draft PR (or in the PR description if no commit is possible) and stop. Do not work around it by touching secrets, keys or deployments.
7. If no task is `open`, make no change and open no PR.
8. Tasks never require mainnet keys, deployments, publishing or secrets. If a task seems to, stop and report it as blocked.
