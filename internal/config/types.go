// Package config loads, validates, and hot-reloads the freesbc.yaml
// configuration file — the single source of truth for FreeSBC.
package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
)

// yamlScalarString decodes one YAML scalar node to its string value,
// handling quoting and escapes; UnmarshalYAML receives raw node bytes
// which include any quote characters the user wrote.
func yamlScalarString(b []byte) (string, error) {
	var s string
	if err := yaml.Unmarshal(b, &s); err != nil {
		return "", err
	}
	return strings.TrimSpace(s), nil
}

// Duration and PortRange read their own value's bytes, so a position in a
// decode error from there counts from the start of the value, not of the
// file. A value that is no scalar is therefore reported without that error:
// by its key (each type has one), with no line and none of the value.

// Duration parses YAML scalars like "60s" or "1h" via time.ParseDuration.
type Duration time.Duration

func (d *Duration) UnmarshalYAML(b []byte) error {
	s, err := yamlScalarString(b)
	if err != nil {
		return errors.New(`shield.ban: want one value such as "60s"`)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(v)
	return nil
}

// Std returns the value as a standard time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// PortRange is an inclusive UDP port range, written as "16384-32768".
type PortRange struct {
	Min, Max uint16
}

// Pairs is how many RTP/RTCP pairs fit in the range: RTP on an even port,
// RTCP on RTP+1 (media.PlanePool.sweep).
func (p PortRange) Pairs() int {
	lo, hi := int(p.Min), int(p.Max)
	if lo%2 != 0 {
		lo++
	}
	if hi < lo {
		return 0
	}
	return (hi - lo + 1) / 2
}

// PairsExcluding is Pairs less the pairs that contain any of ports (the pair
// of an even port p is p, p+1; of an odd port p it is p-1, p), each pair
// counted once. Ports outside the range, and 0, change nothing.
func (p PortRange) PairsExcluding(ports ...int) int {
	lo, hi := int(p.Min), int(p.Max)
	if lo%2 != 0 {
		lo++
	}
	seen := map[int]struct{}{}
	n := p.Pairs()
	for _, port := range ports {
		even := port &^ 1
		if port <= 0 || even < lo || even+1 > hi {
			continue
		}
		if _, dup := seen[even]; dup {
			continue
		}
		seen[even] = struct{}{}
		n--
	}
	return n
}

func (p *PortRange) UnmarshalYAML(b []byte) error {
	s, err := yamlScalarString(b)
	if err != nil {
		return errors.New(`rtp: want one value "min-max"`)
	}
	r, err := ParsePortRange(s)
	if err != nil {
		return err
	}
	*p = r
	return nil
}

// ParsePortRange parses "min-max", the form the rtp key takes.
func ParsePortRange(s string) (PortRange, error) {
	s = strings.TrimSpace(s)
	lo, hi, ok := strings.Cut(s, "-")
	if !ok {
		return PortRange{}, fmt.Errorf("invalid port range %q: want \"min-max\"", s)
	}
	minP, err := strconv.ParseUint(strings.TrimSpace(lo), 10, 16)
	if err != nil {
		return PortRange{}, fmt.Errorf("invalid port range %q: %w", s, err)
	}
	maxP, err := strconv.ParseUint(strings.TrimSpace(hi), 10, 16)
	if err != nil {
		return PortRange{}, fmt.Errorf("invalid port range %q: %w", s, err)
	}
	if minP == 0 || minP >= maxP {
		return PortRange{}, fmt.Errorf("invalid port range %q: min must be >0 and < max", s)
	}
	return PortRange{Min: uint16(minP), Max: uint16(maxP)}, nil
}

// RateLimit is the parsed form of a shield rate limit, e.g. "20/s per_ip".
type RateLimit struct {
	Rate     int
	Interval time.Duration
	PerIP    bool
}

// ParseRateLimit parses "<n>/<s|m|h>[ per_ip]".
func ParseRateLimit(s string) (RateLimit, error) {
	fields := strings.Fields(s)
	if len(fields) == 0 || len(fields) > 2 {
		return RateLimit{}, fmt.Errorf("invalid rate limit %q: want \"<n>/<s|m|h> [per_ip]\"", s)
	}
	var rl RateLimit
	if len(fields) == 2 {
		if fields[1] != "per_ip" {
			return RateLimit{}, fmt.Errorf("invalid rate limit %q: unknown scope %q", s, fields[1])
		}
		rl.PerIP = true
	}
	numStr, unit, ok := strings.Cut(fields[0], "/")
	if !ok {
		return RateLimit{}, fmt.Errorf("invalid rate limit %q: missing \"/\"", s)
	}
	n, err := strconv.Atoi(numStr)
	if err != nil || n <= 0 {
		return RateLimit{}, fmt.Errorf("invalid rate limit %q: rate must be a positive integer", s)
	}
	rl.Rate = n
	switch unit {
	case "s":
		rl.Interval = time.Second
	case "m":
		rl.Interval = time.Minute
	case "h":
		rl.Interval = time.Hour
	default:
		return RateLimit{}, fmt.Errorf("invalid rate limit %q: unit must be s, m, or h", s)
	}
	return rl, nil
}

// StrikeLimit is the parsed form of a shield strike threshold such as
// shield.register_ban: a source is banned once it has collected more than N
// strikes within Window. Off disables it.
type StrikeLimit struct {
	N      int
	Window time.Duration
	Off    bool
}

// DefaultRegisterBan is shield.register_ban when the key is unset.
const DefaultRegisterBan = "10/10m"

// DefaultRegisterBanAOR is shield.register_ban_aor when the key is unset.
const DefaultRegisterBanAOR = "10/10m"

// DefaultAdmissionBan is shield.admission_ban when the key is unset.
const DefaultAdmissionBan = "50/5m"

// DefaultRegisterBanLong is shield.register_ban_long when the key is unset.
const DefaultRegisterBanLong = "20/1h"

// DefaultRegisterBanAORLong is shield.register_ban_aor_long when the key is
// unset.
const DefaultRegisterBanAORLong = "20/1h"

// DefaultAdmissionBanLong is shield.admission_ban_long when the key is unset.
const DefaultAdmissionBanLong = "30/1h"

// Bounds of a strike threshold: a window longer than a day, or a count
// beyond maxStrikeN, is a typo rather than a policy.
const (
	maxStrikeN      = 100000
	maxStrikeWindow = 24 * time.Hour
)

// ParseStrikeLimit parses "<n>/<window>" (window a Go duration such as
// "10m", at least 1s and at most 24h; n from 1 to 100000) or "off".
func ParseStrikeLimit(s string) (StrikeLimit, error) {
	s = strings.TrimSpace(s)
	if s == "off" {
		return StrikeLimit{Off: true}, nil
	}
	numStr, win, ok := strings.Cut(s, "/")
	if !ok {
		return StrikeLimit{}, fmt.Errorf("invalid strike limit %q: want \"<n>/<window>\" or \"off\"", s)
	}
	n, err := strconv.Atoi(numStr)
	if err != nil || n < 1 || n > maxStrikeN {
		return StrikeLimit{}, fmt.Errorf("invalid strike limit %q: n must be an integer from 1 to %d", s, maxStrikeN)
	}
	d, err := time.ParseDuration(win)
	if err != nil || d < time.Second || d > maxStrikeWindow {
		return StrikeLimit{}, fmt.Errorf("invalid strike limit %q: window must be a duration from 1s to 24h", s)
	}
	return StrikeLimit{N: n, Window: d}, nil
}
