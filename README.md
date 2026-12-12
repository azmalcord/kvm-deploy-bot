# Azmal Docker VPS Manager

Docker-native Discord VPS manager. Uses Docker containers only (no LXC/LXD) and has no web console.

## Included
- Ubuntu 24.04 and Debian 13 Docker VPS images
- `!create RAM_GB CPU_CORES DISK_GB [@member]` with OS selector
- Owner-only `!admin-add`, `!admin-remove`, `!admin-list`
- Bot-admin VPS creation/deletion; owners manage their own VPS controls
- Start, stop, restart, refresh, reinstall, SSH key rotation, snapshots, suspend/unsuspend
- Ed25519 SSH keys only; SSH password login disabled
- SSHX temporary browser terminal button
- Per-VPS Tailscale: each VPS owner enters their own auth key through a Discord modal
- Docker memory/CPU limits and requested disk quota

## Install
```bash
unzip azmal-docker-bot.zip
cd azmal-docker-bot
sudo bash install.sh
sudo nano /opt/azmal-vps-bot/.env
# Set DISCORD_TOKEN, BOT_OWNER_ID, and PUBLIC_HOST
sudo systemctl enable --now azmal-vps-bot
```

Invite the bot with Message Content Intent enabled in the Discord Developer Portal. The bot needs access to the Docker daemon.

## Commands
- `!help`
- `!create 1 1 10 [@member]` (bot admins only)
- `!vps`, `!manage`
- `!delete <id>`, `!renew <id> <days>` (bot admins only)
- `!admin-add @user`, `!admin-remove @user`, `!admin-list` (bot owner only)
- `!doctor` (bot admins only)

## SSH keys
The bot generates an Ed25519 keypair. The private key is DM'd to the VPS owner and is not stored by the bot. Connect using the host and SSH port displayed by the bot:
```bash
ssh -i ./your-private-key root@YOUR_PUBLIC_HOST -p SSH_PORT
```

## SSHX
Open Manage and press **SSHX** on a running VPS. It runs the SSHX session inside that VPS and returns the session URL. Sessions are stopped after `SSHX_TTL_SECONDS` (default 30 minutes). Anyone with the session URL may be able to access that terminal; treat it as a secret.

## Tailscale
1. The VPS owner opens `!manage`, selects their VPS, and presses **Connect Tailscale**.
2. They paste their own Tailscale auth key into the private Discord modal. The bot uses it to authenticate that VPS; it does not save the key in `.env` or the database.
3. After connection, press **Tailscale IP** to display the private IP and connect with `ssh -i your-private-key root@TAILSCALE_IP`.
4. Each VPS has its own Tailscale daemon and state. After reinstalling a VPS, its owner must connect Tailscale again.

Tailscale requires `/dev/net/tun` on the Docker host and the container's `NET_ADMIN` capability. The bot requests both. Ensure your Tailscale ACLs/grants allow the intended SSH traffic. Use a key with the shortest practical expiry and least privilege.

## Disk quota note
Docker `--storage-opt size=` requires a compatible storage driver/filesystem configuration (commonly overlay2 on XFS with project quotas). VPS creation fails rather than silently ignoring the disk limit.

## Security
Keep `.env` and private SSH keys secret. Do not expose the Docker socket to untrusted users: Docker daemon access is effectively host-root access.
