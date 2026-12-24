# Receiving guest: for each cell, apply its settings, run wiretap_recv, print the results.
irqs=$(awk '/virtio.*(input|output)/ {sub(":", "", $1); print $1}' /proc/interrupts)
irq_cpus() { for i in $irqs; do echo "$1" > /proc/irq/$i/smp_affinity_list; done; }  # e.g. irq_cpus 1
echo "@nic $(ethtool -i eth0 | tr '\n' ' ') | $(ethtool -T eth0 | tr '\n\t' '  ')"
echo "@rings $(ethtool -g eth0 2>&1 | tr '\n\t' '  ')"
echo "@coalescing $(ethtool -c eth0 2>&1 | tr '\n\t' '  ') | set rx-usecs 0: $(ethtool -C eth0 rx-usecs 0 2>&1 | tr '\n' ' ')"
echo "@isolated cpus=$(cat /sys/devices/system/cpu/isolated) nohz_full=$(cat /sys/devices/system/cpu/nohz_full 2>/dev/null)"
echo "@idle governor=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo none) states=$(ls -d /sys/devices/system/cpu/cpu0/cpuidle/state* 2>/dev/null | wc -l)"

defaults() {
  PROFILE=
  sysctl -qw net.core.rmem_max=212992 net.core.busy_poll=0 net.core.busy_read=0 \
    net.core.netdev_max_backlog=1000 net.core.netdev_budget=300
  echo madvise > /sys/kernel/mm/transparent_hugepage/enabled
  irq_cpus "0-$(($(nproc) - 1))"
}
udp() { awk '/^Udp:/ {if (n++) print $4, $6}' /proc/net/snmp; }            # InErrors RcvbufErrors
nic() { awk -F'[: ]+' '/eth0/ {print $4, $6}' /proc/net/dev; }              # rx packets, rx drops

while IFS=';' read -r name setup send recv; do
  case $name in ''|'#'*) continue;; esac
  defaults
  eval "$setup"
  rm -rf /tmp/r; mkdir /tmp/r
  u0=$(udp); n0=$(nic)
  wiretap_recv --iface eth0 --latency-dir /tmp/r --log-json $recv 2> /tmp/r/log &
  pid=$!
  until grep -q '"startup"' /tmp/r/log || ! kill -0 $pid; do sleep 0.05; done
  echo "$name" | nc -l -p 9000 > /dev/null
  if [ -n "$PROFILE" ]; then # no hardware counters in the guest: sample on the CPU clock
    perf record -q -e cpu-clock -F 2000 -g -p $pid -o /tmp/r/perf.data 2> /dev/null &
  fi
  nc -l -p 9001 > /tmp/r/sent < /dev/null
  cpu=$(for t in /proc/$pid/task/*; do awk '{print $2 "=" ($14 + $15) / 100}' $t/stat; done | tr '\n' ' ')
  kill -INT $pid; wait $pid
  echo "@cell $name"
  echo "@setup $setup"
  echo "@recvargs $recv"
  echo "@sent $(cat /tmp/r/sent)"
  echo "@udp $u0 $(udp)"
  echo "@net $n0 $(nic)"
  echo "@cpu $cpu"
  grep '^{' /tmp/r/log | sed 's/^/@log /'
  grep '^book:\|^gaps:\|^timestamps:' /tmp/r/log | sed 's/^/@text /'
  echo "@latency $(tr -d '\n' < /tmp/r/wiretap-latency.json)"
  if [ -n "$PROFILE" ]; then
    wait
    perf report -i /tmp/r/perf.data --stdio --no-children -g none -s comm,symbol 2> /dev/null |
      grep '%' | head -40 | sed 's/^/@perf /'
  fi
done < /cells
echo "@done"
