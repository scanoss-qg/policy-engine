package ir

import (
	"fmt"
	"regexp"
	"strconv"
)

// Duration component lengths in seconds. A year is 365.25 days and a month is
// a year/12, so P1Y6M and PT12H round-trip to the values the compiler emits.
const (
	secondsPerSecond = 1
	secondsPerMinute = 60
	secondsPerHour   = 3600
	secondsPerDay    = 86400
	secondsPerWeek   = 7 * secondsPerDay
	secondsPerYear   = 31557600
	secondsPerMonth  = secondsPerYear / 12
)

// durationRE matches the subset of ISO 8601 durations used by policies:
// P[nY][nM][nW][nD][T[nH][nM][nS]]. The leading-M group is months, the
// trailing-M group (after T) is minutes.
var durationRE = regexp.MustCompile(
	`^P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$`,
)

// ParseISO8601Duration converts an ISO 8601 duration string to whole seconds.
// It returns an error for syntactically invalid input or a bare "P"/"PT" with
// no components.
func ParseISO8601Duration(s string) (int64, error) {
	m := durationRE.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("invalid ISO 8601 duration %q", s)
	}

	factors := [...]int64{
		secondsPerYear, secondsPerMonth, secondsPerWeek, secondsPerDay,
		secondsPerHour, secondsPerMinute, secondsPerSecond,
	}

	var total int64
	matched := false
	for i, f := range factors {
		g := m[i+1]
		if g == "" {
			continue
		}
		matched = true
		n, err := strconv.ParseInt(g, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid ISO 8601 duration %q: %w", s, err)
		}
		total += n * f
	}
	if !matched {
		return 0, fmt.Errorf("invalid ISO 8601 duration %q: no components", s)
	}
	return total, nil
}
