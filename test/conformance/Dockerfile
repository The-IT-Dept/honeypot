# The reference machine for record.sh: Ubuntu 24.04 with the tools a server usually has.
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends cron openssl xxd \
  bsdextrautils file binutils procps busybox-static curl wget unzip zip sudo bc iproute2 net-tools netcat-openbsd \
  psmisc bash-completion ca-certificates bzip2 xz-utils lsof dnsutils iputils-ping git ed jq >/dev/null && rm -rf /var/lib/apt/lists/*
