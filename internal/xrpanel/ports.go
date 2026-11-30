package xrpanel

import (
	"crypto/rand"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

// DefaultSubPort is the panel subscription server port (3x-ui default
// 2096). Like the panel port it must never be DNATed to a landing
// server: a whole-server binding that forwards it makes the relay's
// own subscription unreachable (the client gets the landing's
// subscription instead). It is auto-reserved by ReservedPortsFor.
const DefaultSubPort = 2096
const (
	MinRelayPort = 20000
	MaxRelayPort = 39999
)

// mergePorts returns the sorted, deduplicated union of two port lists.
func mergePorts(a, b []int) []int {
	seen := make(map[int]bool, len(a)+len(b))
	out := make([]int, 0, len(a)+len(b))
	for _, p := range append(append([]int{}, a...), b...) {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

// ParseReservedPorts parses a comma-separated port list ("3500, 51820")
// into a sorted, deduplicated []int. Garbage and out-of-range values are
// dropped; an empty string yields an empty (non-nil) slice.
func ParseReservedPorts(s string) []int {
	seen := map[int]struct{}{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 1 || n > 65535 {
			continue
		}
		seen[n] = struct{}{}
	}
	out := make([]int, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Ints(out)
	return out
}

// FormatReservedPorts renders a port list back to comma-separated form.
func FormatReservedPorts(ports []int) string {
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			parts = append(parts, strconv.Itoa(p))
		}
	}
	return strings.Join(parts, ",")
}

// BuildAvoidSet merges every port that must not be handed out as a relay
// listen port: already-used rule ports, the server's reserved ports, the
// relay's SSH port, the WireGuard port and the panel port (3500) and the
// subscription port (2096).
func BuildAvoidSet(usedPorts []int, reservedPorts []int, extra ...int) map[int]bool {
	avoid := map[int]bool{PanelPort: true, DefaultSubPort: true}
	for _, p := range usedPorts {
		avoid[p] = true
	}
	for _, p := range reservedPorts {
		avoid[p] = true
	}
	for _, p := range extra {
		avoid[p] = true
	}
	return avoid
}

// PickRandomPort draws one port from [MinRelayPort, MaxRelayPort] that is
// not in avoid. It uses crypto/rand and retries; when the range is
// (near-)exhausted it returns 0. Pure except for randomness, so tests pass
// their own *rand.Rand-free deterministic check via IsPortFree instead.
// The cryptoRand indirection keeps the function testable without importing
// math/rand into production code paths.
func PickRandomPort(avoid map[int]bool) int {
	for tries := 0; tries < 200; tries++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(MaxRelayPort-MinRelayPort+1)))
		if err != nil {
			return 0
		}
		port := MinRelayPort + int(n.Int64())
		if !avoid[port] {
			return port
		}
	}
	return 0
}

// IsPortFree reports whether port may be used as a relay listen port:
// inside the relay range and not in the avoid set.
func IsPortFree(port int, avoid map[int]bool) bool {
	return port >= MinRelayPort && port <= MaxRelayPort && !avoid[port]
}

// ReservedPortsFor returns the full reserved set for one server: its
// configured reserved ports plus its SSH port, the WireGuard port, the
// panel port and the subscription port. Whole-server DNAT skips exactly
// these.
func ReservedPortsFor(server *XRServer, wgPort int) []int {
	ports := ParseReservedPorts(server.ReservedPorts)
	seen := map[int]bool{}
	out := make([]int, 0, len(ports)+4)
	for _, p := range append(ports, server.SSHPort, wgPort, PanelPort, DefaultSubPort) {
		if p < 1 || p > 65535 || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// IsSystemReservedPort reports whether port is one of the ports that can
// never host an inbound or a relay rule on this server: panel port,
// subscription port, the server's SSH port or the WireGuard port.
// Ports that are only in the server's configured ReservedPorts list
// (e.g. auto-added inbound ports) are NOT system-reserved — that list
// is the DNAT skip list, and an inbound's own port belongs on it.
func IsSystemReservedPort(server *XRServer, port, wgPort int) bool {
	switch port {
	case PanelPort, DefaultSubPort, server.SSHPort, wgPort:
		return true
	}
	return false
}

// AddReservedPort returns ports with port added (sorted, deduplicated).
// It is the pure half of Service.ReserveInboundPort.
func AddReservedPort(ports string, port int) string {
	if port < 1 || port > 65535 {
		return ports
	}
	list := ParseReservedPorts(ports)
	for _, p := range list {
		if p == port {
			return FormatReservedPorts(list)
		}
	}
	list = append(list, port)
	sort.Ints(list)
	return FormatReservedPorts(list)
}

// RemoveReservedPort returns ports with port removed (sorted,
// deduplicated). It is the pure half of Service.ReleaseInboundPort:
// deleting an inbound releases its port from the DNAT skip list, so a
// later inbound (or a later binding refresh) can use it again.
// Removing a port that is not listed leaves the input unchanged.
func RemoveReservedPort(ports string, port int) string {
	if port < 1 || port > 65535 {
		return ports
	}
	list := ParseReservedPorts(ports)
	kept := make([]int, 0, len(list))
	for _, p := range list {
		if p != port {
			kept = append(kept, p)
		}
	}
	if len(kept) == len(list) {
		return FormatReservedPorts(list)
	}
	return FormatReservedPorts(kept)
}
