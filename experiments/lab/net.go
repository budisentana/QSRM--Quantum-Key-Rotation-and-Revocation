package lab

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Network emulation on the loopback of a container of its own. Never run
// on the host: InContainer guards every call.

func InContainer() bool { _, err := os.Stat("/.dockerenv"); return err == nil }

func tc(args string) {
	if !InContainer() {
		Must(fmt.Errorf("tc is only used inside the experiment's container (scripts/run.sh)"))
	}
	if b, err := exec.Command("tc", strings.Fields(args)...).CombinedOutput(); err != nil {
		Must(fmt.Errorf("tc %s: %w: %s", args, err, b))
	}
}

// SetRTT delays every packet on loopback by rtt/2, so every connection of
// the experiment has this round-trip time.
func SetRTT(rtt time.Duration) {
	if rtt == 0 {
		if InContainer() {
			exec.Command("tc", "qdisc", "del", "dev", "lo", "root").Run()
		}
		return
	}
	tc(fmt.Sprintf("qdisc replace dev lo root netem delay %dus limit 1000000", rtt.Microseconds()/2))
}

// PartitionIP is the address that Partition cuts off.
const PartitionIP = "127.0.0.2"

// SetupPartition prepares loopback so that Partition can drop all packets
// from and to PartitionIP. TCP sees plain packet loss: no reset, and its
// retransmission timer backs off as in a real partition.
func SetupPartition() {
	tc("qdisc replace dev lo root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0")
	tc("qdisc add dev lo parent 1:4 handle 40: netem loss 100%")
}

func Partition(on bool) {
	if !on {
		tc("filter del dev lo parent 1: prio 1")
		return
	}
	tc("filter add dev lo parent 1: protocol ip prio 1 u32 match ip dst " + PartitionIP + "/32 flowid 1:4")
	tc("filter add dev lo parent 1: protocol ip prio 1 u32 match ip src " + PartitionIP + "/32 flowid 1:4")
}
