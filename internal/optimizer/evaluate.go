// Package optimizer contains offline, side-effect-free quality evaluation
// primitives for the Adaptive Inbound Optimizer (AIO).
//
// Nothing in this package can modify inbounds, DNS, subscriptions, kernel
// settings or any production configuration, and nothing in this package can
// reach MCP mutation tools, credentials, a shell or the network. It exists so
// that evaluation logic is deterministic, testable and auditable in isolation
// from the remediation safety boundary in internal/remediate.
//
// A result of this package is review eligibility only. It is never a
// deployment authorization.
package optimizer

// The evaluation engine is composed of:
//
//	measurement.go  typed observations with explicit presence states
//	policy.go       configurable gates and ranking weights with validation
//	gates.go        hard eligibility gates and benchmark comparability
//	ranking.go      bounded, directionally correct weighted ranking
//	result.go       structured Result and the pure Evaluate entry point
//	latency.go      route-specific empirical latency baselines
//	purpose.go      offline speed/gaming objective grouping preview
//	demo.go         explicitly synthetic fixtures for the read-only CLI demo
//
// See docs/aio-milestone-1.md for the full contract.
