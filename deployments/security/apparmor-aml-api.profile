#include <tunables/global>

# Least-privilege AppArmor profile for AML Sentinel API & Worker containers (Section 11)
# Load on Kubernetes worker nodes via Security Profiles Operator or DaemonSet, then reference:
#   securityContext.appArmorProfile: { type: Localhost, localhostProfile: aml-sentinel-api }
profile aml-sentinel-api flags=(attach_disconnected,mediate_deleted) {
  #include <abstractions/base>
  #include <abstractions/nameservice>

  # Allow TCP/UDP IPv4/IPv6 & UNIX domain sockets ONLY (deny raw/packet sockets)
  network inet stream,
  network inet dgram,
  network inet6 stream,
  network inet6 dgram,
  network unix stream,
  network unix dgram,
  deny network raw,
  deny network packet,

  # Read-only application code, Python runtime, installed packages & TLS/CA bundles
  /usr/bin/python* rix,
  /usr/local/bin/python* rix,
  /usr/lib/** mr,
  /usr/local/lib/** mr,
  /lib/** mr,
  /runtime-libs/** mr,
  /install/** mr,
  /app/** r,
  /etc/ssl/** r,
  /etc/ca-certificates/** r,
  /etc/hosts r,
  /etc/resolv.conf r,
  /etc/nsswitch.conf r,
  /var/run/secrets/tls/** r,
  /var/run/secrets/kubernetes.io/serviceaccount/** r,

  # Bounded scratch & Prometheus multiprocess tmpfs (no execution!)
  /tmp/ rw,
  /tmp/** rw,
  deny /tmp/** x,

  # Minimal /proc & /dev access required by OpenSSL/Python/XGBoost
  /dev/null rw,
  /dev/zero r,
  /dev/urandom r,
  /dev/random r,
  owner @{PROC}/@{pid}/fd/ r,
  owner @{PROC}/@{pid}/stat r,
  owner @{PROC}/@{pid}/status r,
  owner @{PROC}/@{pid}/maps r,
  @{PROC}/cpuinfo r,
  @{PROC}/meminfo r,

  # Explicitly deny kernel control, ptrace, mounts, shells & capability escalation
  deny @{PROC}/sys/** wklx,
  deny /sys/** wklx,
  deny /bin/sh x,
  deny /bin/bash x,
  deny /bin/dash x,
  deny mount,
  deny umount,
  deny ptrace,
  deny capability,
}
