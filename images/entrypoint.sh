#!/usr/bin/env bash
set -euo pipefail
mkdir -p /run/sshd /root/.ssh
chmod 700 /root/.ssh
ssh-keygen -A

# Tailscale is started on demand when the VPS owner submits their own key in Discord.
exec /usr/sbin/sshd -D -e
