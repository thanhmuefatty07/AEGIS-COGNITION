#include <tunables/global>

profile aegis-disposable-sandbox flags=(attach_disconnected,mediate_deleted) {
  #include <abstractions/base>

  # Deny dangerous kernel capabilities unconditionally
  deny capability sys_admin,
  deny capability sys_ptrace,
  deny capability sys_module,
  deny capability sys_rawio,
  deny capability net_admin,
  deny capability net_raw,
  deny capability dac_override,
  deny capability dac_read_search,

  # Deny kernel, proc memory, and credential-store inspection paths
  deny /proc/*/mem rwklx,
  deny /proc/*/environ r,
  deny /proc/kcore r,
  deny /sys/kernel/** w,
  deny /sys/firmware/** rwklx,
  deny /dev/mem rwklx,
  deny /dev/kmem rwklx,
  deny ptrace,
  deny mount,
  deny umount,
  deny pivot_root,

  # Allow read-only access to standard runtime libraries & binaries
  /usr/** rix,
  /bin/** rix,
  /lib/** rix,
  /lib64/** rix,
  /etc/ld.so.cache r,
  /etc/ssl/certs/** r,
  /etc/hosts r,
  /etc/resolv.conf r,
  /dev/null rw,
  /dev/zero r,
  /dev/urandom r,

  # Restrict writes strictly to the mounted disposable workspace
  /workspace/** rwkl,
  owner /tmp/aegis-sandbox-*/** rwkl,
}
