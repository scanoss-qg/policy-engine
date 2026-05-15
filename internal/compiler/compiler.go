package compiler

import (
	"fmt"

	"github.com/scanoss/policy-engine/internal/ir"
)

// Compile is the top-level entry point. It runs the four stages —
// validate, lower, emit, format — and returns the resulting Rego module.
//
// On error, the partial Rego (if any) is discarded and the error describes
// the problem in user-facing terms.
func Compile(p *ir.Policy) (string, error) {
	if err := Validate(p); err != nil {
		return "", fmt.Errorf("validate: %w", err)
	}

	dnf := Lower(&p.Expression)
	if len(dnf) == 0 {
		return "", fmt.Errorf("lower: empty DNF (this should not happen post-validation)")
	}

	rego := Emit(p, dnf)
	rego = Format(rego)
	return rego, nil
}

// Format normalizes whitespace in the generated Rego: trims trailing
// whitespace per line, collapses multiple blank lines, ensures a trailing
// newline. We deliberately do NOT run 'opa fmt' as a subprocess to keep
// the compiler self-contained.
func Format(s string) string {
	// Simple normalization that's good enough for stable snapshots.
	// Real opa fmt would do more (alignment, comment positioning, etc.).
	lines := splitLines(s)
	out := make([]string, 0, len(lines))
	prevBlank := false
	for _, line := range lines {
		trimmed := rtrim(line)
		isBlank := trimmed == ""
		if isBlank && prevBlank {
			continue
		}
		out = append(out, trimmed)
		prevBlank = isBlank
	}
	// Ensure exactly one trailing newline.
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return joinLines(out) + "\n"
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func joinLines(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	n := 0
	for _, l := range lines {
		n += len(l) + 1
	}
	buf := make([]byte, 0, n)
	for i, l := range lines {
		if i > 0 {
			buf = append(buf, '\n')
		}
		buf = append(buf, l...)
	}
	return string(buf)
}

func rtrim(s string) string {
	end := len(s)
	for end > 0 && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\r') {
		end--
	}
	return s[:end]
}
