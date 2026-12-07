package collector

import "strings"

var virtualBridgePrefixes = []string{
	"docker",
	"veth",
	"br-",
	"cni",
	"flannel",
	"virbr",
	"podman",
	"kube-",
	"cali",
}

// shouldSkipCaptureInterface reports whether a packet captured from ifName on
// an unbound AF_PACKET socket duplicates traffic already seen on the host NIC.
// Loopback is skipped only on outgoing copies so loopback-only setups keep
// inbound visibility without double-counting every frame.
func shouldSkipCaptureInterface(ifName string, isLoopbackOutgoing bool) bool {
	name := strings.ToLower(strings.TrimSpace(ifName))
	if name == "" {
		return false
	}
	if name == "lo" {
		return isLoopbackOutgoing
	}
	for _, prefix := range virtualBridgePrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
