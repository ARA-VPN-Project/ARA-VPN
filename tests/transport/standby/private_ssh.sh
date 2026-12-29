# Disposable guest only. A dedicated, unprivileged user can run one test command.
ssh_lab_start(){
    keydir=/run/lab-ssh
    mkdir -m0755 "$keydir"
    mkdir -p -m0755 /run/sshd
    useradd --no-create-home --home-dir / --shell /bin/sh --password '*' aratunneltest
    ssh-keygen -q -t ed25519 -N '' -f "$keydir/host"
    ssh-keygen -q -t ed25519 -N '' -f "$keydir/client"
    printf 'restrict,command="/usr/bin/id -un" %s\n' "$(cat "$keydir/client.pub")" > "$keydir/authorized_keys"
    chmod 0644 "$keydir/authorized_keys"
    printf '192.0.2.20,10.77.82.2,10.77.82.4 %s\n' "$(cat "$keydir/host.pub")" > "$keydir/known_hosts"
    ip netns exec exit /usr/sbin/sshd -f /dev/null -D -e -h "$keydir/host" \
       -o PermitRootLogin=no -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
       -o AuthenticationMethods=publickey -o AllowUsers=aratunneltest -o DisableForwarding=yes \
       -o PidFile="$keydir/pid" -o AuthorizedKeysFile="$keydir/authorized_keys" > "$keydir/server.log" 2>&1 &
    sshpid=$!
    sleep .5
    verify_ssh 192.0.2.20
}
verify_ssh(){
    local reply
    reply=$(ip netns exec edge ssh -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=3 \
        -o IdentitiesOnly=yes -o UserKnownHostsFile="$keydir/known_hosts" -o GlobalKnownHostsFile=/dev/null \
        -F /dev/null -i "$keydir/client" aratunneltest@"$1" id -un) || return 1
    [ "$reply" = aratunneltest ] || return 1
    echo "PASS SSH $1"
}
