# Dependency maintenance

Dependabot checks Cargo dependencies and GitHub Actions every Tuesday at 05:00 UTC using its native schedule. Routine version updates are grouped into Cargo patch, Cargo minor/major, and GitHub Actions pull requests. Cargo has a limit of three open version-update pull requests; GitHub Actions has a limit of one. Security updates are independent of this schedule and are not suppressed. Grouping reduces redundant builds but does not guarantee a fixed number of pull requests.

Only Cargo patch updates that modify Cargo.toml or Cargo.lock are eligible for automatic squash merging. Minor and major updates, changes to workflow dependencies, and updates without a lockfile require manual review. The privileged workflow does not check out or run pull request code. All pull requests must pass the required Windows CI check. The merge workflow is triggered only for changes to Cargo.toml or Cargo.lock and skips the grouped Cargo review branch. Verified metadata remains the final version-change gate. Concurrent runs for the same pull request are cancelled when superseded. Windows CI keeps its required build job for every pull request targeting main and verifies direct pushes to main; it cancels superseded runs without skipping required checks. No additional scheduled Actions workflow is needed.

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

Existing open pull requests may retain their original grouping until Dependabot processes the new configuration. Minor and major updates, including potentially breaking pre-1.0 minor versions, must be reviewed manually.

The workflow deliberately refuses to enable auto-merge when the required GitHub Actions build check (integration ID 15368) or strict status-check policy is missing. The owner can still review and merge updates manually.
