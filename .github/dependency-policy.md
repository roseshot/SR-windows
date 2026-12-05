# Dependency maintenance

Dependabot checks Cargo dependencies and GitHub Actions weekly. Related Shadowsocks crates are grouped to reduce version skew.

Only Cargo patch updates that modify Cargo.toml or Cargo.lock are eligible for automatic squash merging. Minor and major updates, changes to workflow dependencies, and updates without a lockfile require manual review. The privileged workflow does not check out or run pull request code. All pull requests must pass the required Windows CI check.

## Repository settings

Under **Settings > General > Pull Requests**, enable **Allow squash merging**, **Allow auto-merge**, and **Automatically delete head branches**. Disabling merge commits is optional.

Under **Settings > Rules > Rulesets**, create an active branch ruleset targeting main:

- Require a pull request before merging.
- Required approvals: 0 (to permit unattended Dependabot updates).
- Allowed merge methods: squash.
- Require status checks to pass: select the **build** job from **GitHub Actions**.
- Require branches to be up to date before merging.
- Block force pushes and restrict deletions.
- Require linear history.
- Leave merge queue and signed-commit requirements disabled unless the automation is updated accordingly.
- Do not add GitHub Actions or Dependabot as bypass actors.

For a repository owner who intentionally retains direct pushes, a repository administrator may be configured as an Always bypass actor. This bypass also exempts that actor from the required CI checks; use it only for reviewed and locally tested changes. For stronger protection, omit all bypass actors and use pull requests for every change.

Under **Settings > Actions > General**, keep the default workflow token permissions read-only. The auto-merge workflow requests write access only for its trusted merge job. It does not approve pull requests, require a personal access token, or use Actions artifacts.

Enable Dependabot alerts and security updates under the repository security settings.

## Actions execution policy

Since December 2, 2026, GitHub blocks pull_request_target by default in public repositories. Under **Settings > Actions > Policies**, create an active policy scoped only to `.github/workflows/dependabot-auto-merge.yml` that permits the `pull_request_target` event. If restricting actors, permit Dependabot. Do not allow the event repository-wide. The workflow must never check out or execute untrusted pull request code. Check **Policy insights** for blocked runs.

See [GitHub's workflow execution policy documentation](https://docs.github.com/en/actions/how-tos/administer/control-workflow-execution).

## Verification

Commit Cargo.lock, confirm Windows CI is passing, and enable the ruleset and repository auto-merge setting before relying on automation. Check the first Dependabot patch pull request to confirm the auto-merge job succeeds and the pull request remains blocked until the required Windows CI build passes.

The workflow deliberately refuses to enable auto-merge when the required GitHub Actions build check (integration ID 15368) or strict status-check policy is missing. The owner can still review and merge updates manually.
