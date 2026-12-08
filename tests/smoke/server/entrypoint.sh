#!/bin/sh
set -eu
umask 077
# Secrets are copied into a stopped, test-owned container, never into its image.
test -s /fixture/passwords
chpasswd < /fixture/passwords
for account in alice bob; do
    install -d -m 0700 -o "$account" -g "$account" "/home/$account/.ssh"
    if test -f "/fixture/$account.pub"; then
        install -m 0600 -o "$account" -g "$account" "/fixture/$account.pub" "/home/$account/.ssh/authorized_keys"
    fi
done
# Every container/start gets fresh host keys; clients obtain pins via docker exec.
rm -f /etc/ssh/ssh_host_*
ssh-keygen -A
/usr/sbin/sshd -t
exec /usr/sbin/sshd -D -e
