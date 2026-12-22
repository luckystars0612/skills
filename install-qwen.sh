#!/usr/bin/env sh
# Install every skill in this repo (plus its slash commands) into Qwen Code.
#
#   Skills   -> $QWEN_HOME/skills/<name>/     (default: ~/.qwen/skills)
#   Commands -> $QWEN_HOME/commands/<cmd>.md   (default: ~/.qwen/commands)
#
# Qwen Code uses the same layout and SKILL.md format as Claude Code, so this
# only points install.sh at another home. It does not read ~/.claude/skills.
#
# Usage: ./install-qwen.sh [--dry-run]
set -eu
REPO_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CLAUDE_HOME="${QWEN_HOME:-$HOME/.qwen}" HOST_NAME="Qwen Code" exec "$REPO_DIR/install.sh" "$@"
