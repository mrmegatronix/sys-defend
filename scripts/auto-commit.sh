#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_DIR"

PUSH=false
MSG=""
for arg in "$@"; do
  case "$arg" in
    --push) PUSH=true ;;
    *) MSG="$arg" ;;
  esac
done

if [ -z "$(git status --porcelain)" ]; then
  echo "auto-commit: working tree clean"
  exit 0
fi

# Secret / PIN guard on staged & unstaged tracked changes
if git status --porcelain | grep -Eq '(\.env|\.pin|pin\.txt|\.key|\.pem)$'; then
  echo "auto-commit BLOCKED: sensitive file (.env/.pin/.key/.pem) detected" >&2
  exit 1
fi

export PATH="$HOME/.local/go/bin:$PATH"
if command -v go >/dev/null 2>&1; then
  go vet ./...
  go test -race ./...
fi

git add -A
if git diff --cached --quiet; then
  echo "auto-commit: nothing staged"
  exit 0
fi

if [ -z "$MSG" ]; then
  CHANGED="$(git diff --cached --name-only | head -n 5 | paste -sd ', ' -)"
  MSG="chore(auto): update ${CHANGED} ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
fi

git commit -m "$MSG"
if [ "$PUSH" = true ]; then
  git push
fi
