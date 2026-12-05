# Dependency maintenance

Dependabot checks Cargo and GitHub Actions every Tuesday at 05:00 UTC using its native schedule. Routine version updates are grouped by ecosystem, with one open version-update pull request per ecosystem. Security updates are independent of the schedule and may create additional pull requests.

All non-draft Dependabot pull requests targeting main are eligible for automatic squash merging, regardless of ecosystem, semantic version change, or lockfile presence. The required Validate Windows x64 check must pass and the branch must be up to date. The Windows Validation workflow checks formatting, lints and tests all targets, and verifies standalone debug executable linking using a consistent Windows x64 target. Optimized release compilation runs only for version tags. GitHub enforces all applicable repository rules, and the automation never requests an administrator bypass.

The privileged workflow verifies the event actor and pull request author using GitHub-provided context. It never checks out or executes pull request code. It uses the built-in GitHub token and CLI, without a metadata action, separate scheduled workflow, or Actions artifacts. Superseded runs for the same pull request are cancelled.

## Repository settings

Under **Settings > General > Pull Requests**, enable **Allow squash merging**, **Allow auto-merge**, and **Automatically delete head branches**.

Under **Settings > Rules > Rulesets**, keep an active branch ruleset targeting main:

- Require a pull request before merging.
- Required approvals: 0.
- Allowed merge methods: squash.
- Require the **Validate Windows x64** check from **GitHub Actions** (integration ID 15368).
- Require branches to be up to date before merging.
- Block force pushes and restrict deletions.
- Require linear history.
- Do not add GitHub Actions or Dependabot as bypass actors.

The repository administrator may retain an Always bypass for intentional direct pushes, but that exemption also bypasses CI requirements for the administrator. The automation does not use that exemption.

Under **Settings > Actions > General**, keep default workflow token permissions read-only. Only the trusted auto-merge job requests write access. Enable Dependabot alerts and security updates under the repository security settings.

## Actions execution policy

Keep the existing scoped policy permitting the pull_request_target event for .github/workflows/dependabot-auto-merge.yml. Do not enable privileged execution repository-wide. Check Policy insights if a run is blocked.

## Verification

When migrating the ruleset from the old build check, replace it with Validate Windows x64 from GitHub Actions after the new check is registered. Do not remove the old check without adding the new check. Automatic merging fails closed while the new required check is absent.

Confirm the first eligible Dependabot pull request enables auto-merge and remains blocked until required CI succeeds. The workflow refuses to enable auto-merge if the required Validate Windows x64 check from GitHub Actions or strict status-check policy is missing. Existing open pull requests may retain their previous grouping until Dependabot processes the new configuration.

Prepare the pinned upstream source before resolving Cargo path dependencies. Cargo.lock must be committed for reproducible application builds and releases; upstream candidate tags are tested against the unchanged patch series before promotion. Update the selected tag, commit and validated lockfiles; change individual patches only when review identifies a conflict or upstream fix. Do not patch dependency versions or deployment templates; keep the upstream lockfile whenever it satisfies the patched source. The resulting tree is recorded per build, not pinned in the patch set. Cargo Dependabot may not be able to resolve generated path dependencies without preparation; its compatibility with this build layout is not yet verified. It is not an additional auto-merge eligibility gate.
