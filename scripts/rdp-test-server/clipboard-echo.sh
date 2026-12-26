#!/bin/sh
# The live tests' other side on the xrdp fixture, started with the desktop. It acts
# on text the client offers in the clipboard (reading it makes xrdp fetch it from the
# client; copying makes xrdp offer it to the client):
#   solanum-ping:X  answered by copying "echo:X";
#   solanum-draw:X  a terminal that prints the time without end, so that the desktop
#                   keeps changing; "started:X" is copied;
#   solanum-type:X  a terminal that waits for a line; "started:X" is copied, and once
#                   the line is typed "typed:" and the line.
while sleep 0.5; do
  t=$(xclip -selection clipboard -o 2>/dev/null) || continue
  case "$t" in
    solanum-ping:*) printf 'echo:%s' "${t#solanum-ping:}" | xclip -selection clipboard -i ;;
    solanum-draw:*)
      xterm -geometry 80x20+0+0 -e sh -c 'while :; do date; sleep 0.1; done' &
      sleep 1
      printf 'started:%s' "${t#solanum-draw:}" | xclip -selection clipboard -i ;;
    solanum-type:*)
      LC_ALL=C.UTF-8 xterm -u8 -e sh -c 'IFS= read -r line; printf "typed:%s" "$line" | setsid xclip -selection clipboard -i; sleep 3' &
      sleep 1
      printf 'started:%s' "${t#solanum-type:}" | xclip -selection clipboard -i ;;
  esac
done
