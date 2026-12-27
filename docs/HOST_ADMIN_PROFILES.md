# Host administration profiles

The configuration editor uses Admin and Superadmin presets. Superadmin enables
`host_admin_v1` on a compatible Agent. Read the stored YAML and the active
configuration before applying. An older fleet profile with the same label can
have `host_admin_v1` disabled. Its stored command and service restrictions
still apply. Loading the updated preset requires review and explicit apply.

- Linux and Proxmox privileged execution accepts bare executable names,
  resolved using the helper's fixed system PATH. For example, submit
  `["tmux", "-V"]` when tmux is installed there. The Agent denies
  `["/usr/bin/tmux", "-V"]` regardless of that file's presence or a stored
  rule for the bare name. An executable absent from the trusted search path
  can still fail after authorization.
- Windows accepts a trusted executable name or a validated local path to a
  native executable in host administration mode. Relative paths and the
  Agent's path validation still apply.
- The configured command, path and service lists remain visible for review.
  With host administration enabled, effective access also depends on the
  enabled operation, platform rules and path protection. Stored rules matter
  when host administration is disabled. Switching presets does not change the
  lifecycle OTA choice on an existing host.

The install-time Administrator profile, legacy fleet compiler profiles and
editor presets are separate entry points. The legacy compiler retains its
original config and digest contract. Selecting a preset in the editor does not
change an installed Agent until the reviewed configuration is applied.
