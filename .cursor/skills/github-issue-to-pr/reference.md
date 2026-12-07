# github-issue-to-pr reference

## Issue from URL

```bash
gh issue view https://github.com/OWNER/REPO/issues/42 --json title,body
```

## Link PR to issue without auto-close

Use `Refs #42` instead of `Closes #42` in the PR body.

## Draft PR

```bash
gh pr create --draft --title "..." --body "..."
```

## Update an existing branch PR

After new commits:

```bash
git push
```

No second `gh pr create`; use `gh pr view --web` if the user wants the link.

## Base branch not `main`

```bash
git fetch origin
git checkout develop && git pull origin develop
git checkout -b feat/42-slug
# ...
gh pr create --base develop ...
```

## gh not authenticated

```bash
gh auth status
gh auth login
```

Stop and tell the user if login is required; do not store tokens in the repo.

## Parallel issues

One branch per issue. Do not implement unrelated issues on the same branch.

## go-auth toolchain

```bash
mise trust    # once
unset GOROOT
go clean -cache -testcache   # only if version mismatch errors
```

See [README.md](../../../README.md) toolchain section.