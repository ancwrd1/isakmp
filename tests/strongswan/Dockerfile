FROM docker.io/library/debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        strongswan-charon strongswan-swanctl libcharon-extra-plugins libcharon-extauth-plugins \
        libstrongswan-extra-plugins iproute2 \
    && rm -rf /var/lib/apt/lists/*

# EAP-GTC checks the password with PAM: the user part of the identity is a local account
RUN useradd gtc && echo 'gtc:gtc password' | chpasswd \
    && printf 'auth required pam_unix.so\naccount required pam_unix.so\n' > /etc/pam.d/isakmp-test

COPY strongswan.conf /etc/strongswan.conf
COPY swanctl.conf /etc/swanctl/swanctl.conf
COPY entrypoint.sh /entrypoint.sh

ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
