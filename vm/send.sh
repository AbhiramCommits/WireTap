# Sending guest: for each cell, wait for the receiver, replay the file, report what was sent.
cat /dev/vda > /dev/null   # into memory, so that the disk does not set the pace
while IFS=';' read -r name setup send recv; do
  case $name in ''|'#'*) continue;; esac
  until nc 10.9.0.2 9000 < /dev/null 2>/dev/null | grep -q "^$name$"; do sleep 0.1; done
  itchsend /dev/vda --iface-ip 10.9.0.1 $send > /tmp/sent
  sleep 0.5
  until nc 10.9.0.2 9001 < /tmp/sent 2>/dev/null; do sleep 0.1; done
done < /cells
