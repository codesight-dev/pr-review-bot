#!/bin/bash
# Run the PR Review Bot
cd "$(dirname "$0")"
exec venv/bin/uvicorn bot.app:app --host 0.0.0.0 --port 8091
