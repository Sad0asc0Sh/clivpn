// Package stats provides small numeric helpers shared by collector and storage.
package stats

import "sort"

// Percentile returns the p-th percentile (0..100) of samples using linear
// interpolation between closest ranks. Returns 0 for an empty slice.
// The input is not modified.
func Percentile(samples []float64, p float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	s := make([]float64, len(samples))
	copy(s, samples)
	sort.Float64s(s)
	if p <= 0 {
		return s[0]
	}
	if p >= 100 {
		return s[len(s)-1]
	}
	idx := p / 100 * float64(len(s)-1)
	lo := int(idx)
	hi := lo + 1
	if hi >= len(s) {
		return s[len(s)-1]
	}
	frac := idx - float64(lo)
	return s[lo] + frac*(s[hi]-s[lo])
}
