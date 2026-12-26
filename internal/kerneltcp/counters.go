package kerneltcp

import (
	"os"
	"strconv"
	"strings"
)

// Counters are the kernel's TCP sender counters in this network namespace,
// since it was made. They include the gateway's connections to the services,
// which hardly lose packets.
type Counters struct {
	SegmentsSent, Retransmits, FastRetransmit, SACKRecovery, Timeouts, SpuriousRecovery uint64
}

// ReadCounters reads them from /proc; what is missing there is 0.
func ReadCounters() Counters {
	snmp, _ := os.ReadFile("/proc/net/snmp")
	netstat, _ := os.ReadFile("/proc/net/netstat")
	return parseCounters(string(snmp) + "\n" + string(netstat))
}

// parseCounters reads pairs of lines: "Tcp: name name", "Tcp: value value".
func parseCounters(text string) Counters {
	v := map[string]uint64{}
	var names []string
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(names) != len(f) || names[0] != f[0] {
			names = f
			continue
		}
		for i := 1; i < len(f); i++ {
			if n, err := strconv.ParseUint(f[i], 10, 64); err == nil {
				v[f[0]+names[i]] = n
			}
		}
		names = nil
	}
	return Counters{
		SegmentsSent: v["Tcp:OutSegs"], Retransmits: v["Tcp:RetransSegs"],
		FastRetransmit: v["TcpExt:TCPFastRetrans"], SACKRecovery: v["TcpExt:TCPSackRecovery"],
		Timeouts:         v["TcpExt:TCPTimeouts"],
		SpuriousRecovery: v["TcpExt:TCPFullUndo"] + v["TcpExt:TCPPartialUndo"] + v["TcpExt:TCPDSACKUndo"],
	}
}
