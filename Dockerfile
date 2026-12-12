# Azmal native Docker VPS image. Build with BASE_IMAGE=ubuntu:24.04 or debian:13.
ARG BASE_IMAGE=ubuntu:24.04
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.title="Azmal VPS" \
      org.opencontainers.image.vendor="Azmal" \
      org.opencontainers.image.description="Minimal SSH-enabled Docker VPS base image"

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bash ca-certificates curl wget openssh-server sudo \
      iproute2 iputils-ping net-tools procps nano vim-tiny gnupg \
 && install -d -m 0755 /usr/share/keyrings \
 && curl -fsSL https://pkgs.tailscale.com/stable/$(. /etc/os-release && if [ "$ID" = debian ]; then echo debian; else echo ubuntu; fi)/$(. /etc/os-release && echo $VERSION_CODENAME).noarmor.gpg -o /usr/share/keyrings/tailscale-archive-keyring.gpg \
 && curl -fsSL https://pkgs.tailscale.com/stable/$(. /etc/os-release && if [ "$ID" = debian ]; then echo debian; else echo ubuntu; fi)/$(. /etc/os-release && echo $VERSION_CODENAME).tailscale-keyring.list -o /etc/apt/sources.list.d/tailscale.list \
 && apt-get update && apt-get install -y --no-install-recommends tailscale \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -m 0755 /run/sshd \
 && install -d -m 0700 /root/.ssh \
 && printf '%s\n' \
      'PermitRootLogin prohibit-password' \
      'PasswordAuthentication no' \
      'KbdInteractiveAuthentication no' \
      'PubkeyAuthentication yes' \
      'AuthorizedKeysFile .ssh/authorized_keys' \
      'AllowTcpForwarding yes' \
      'X11Forwarding no' \
      'PermitEmptyPasswords no' \
      >> /etc/ssh/sshd_config

COPY images/entrypoint.sh /usr/local/sbin/azmal-entrypoint
RUN chmod 0755 /usr/local/sbin/azmal-entrypoint

EXPOSE 22
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/sbin/azmal-entrypoint"]
