#!/bin/sh
# The clipboard live test's other side (live_rdp_xrdp_clipboard_both_ways), started
# with the desktop: text the client offers that starts with "solanum-ping:" is
# answered by copying "echo:" and the rest. Reading the clipboard makes xrdp fetch
# it from the client; copying makes xrdp offer it to the client.
while sleep 0.5; do
  t=$(xclip -selection clipboard -o 2>/dev/null) || continue
  case "$t" in
    solanum-ping:*) printf 'echo:%s' "${t#solanum-ping:}" | xclip -selection clipboard -i ;;
  esac
done
