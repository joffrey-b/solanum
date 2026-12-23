# A throwaway xrdp server for Solanum's RDP live tests (run-live-tests.sh): xrdp with
# xorgxrdp and openbox, one test user. xrdp offers TLS without NLA, and has its own
# self-signed certificate. Never expose it: the login is a known test password.
# clipboard-echo.sh starts with the desktop and answers the clipboard test. An sshd
# beside it is the jump host of the jump-host test (the same test login): from it,
# 127.0.0.1:3389 is xrdp. It logs to /var/log/sshd.log, which that test reads to see
# the jump host get a goodbye.
FROM debian:bookworm-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends xrdp xorgxrdp openbox xterm xclip dbus-x11 ssl-cert openssh-server \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash rdptest \
 && echo 'rdptest:solanum-rdp-test' | chpasswd \
 && adduser xrdp ssl-cert \
 && printf '#!/bin/sh\nexec openbox-session\n' > /etc/xrdp/startwm.sh \
 && chmod 755 /etc/xrdp/startwm.sh
COPY clipboard-echo.sh /usr/local/bin/clipboard-echo
RUN chmod 755 /usr/local/bin/clipboard-echo \
 && echo 'clipboard-echo &' >> /etc/xdg/openbox/autostart \
 && mkdir -p /run/sshd \
 && printf 'PasswordAuthentication yes\nAllowTcpForwarding yes\nPermitOpen 127.0.0.1:3389\nLogLevel VERBOSE\n' > /etc/ssh/sshd_config.d/solanum-test.conf
EXPOSE 3389 22
CMD ["/bin/sh", "-c", "rm -f /var/run/xrdp/*.pid; /usr/sbin/sshd -E /var/log/sshd.log && xrdp-sesman && exec xrdp --nodaemon"]
