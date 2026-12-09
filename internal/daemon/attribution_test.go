package daemon

import (
	"testing"
	"time"

	"clivpn/internal/collector"
)

func TestToStorageBucketsForwardsAttribution(t *testing.T) {
	out := toStorageBuckets([]collector.BucketSnapshot{{
		Route: collector.RouteKey{
			NodeID: "master", InboundID: 1, Port: 443,
			Protocol: "vless", Transport: "tcp", Attribution: "unresolved_attribution",
		},
		WindowStart: time.Now().UTC(),
	}})
	if len(out) != 1 || out[0].Attribution != "unresolved_attribution" {
		t.Fatalf("collector attribution was lost in transport: %+v", out)
	}
}
