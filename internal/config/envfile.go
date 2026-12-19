package config

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

// envVarName matches a valid environment variable name, the same grammar
// expandEnv accepts inside ${VAR}.
var envVarName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// LoadEnvFile reads and parses a systemd-style environment file (one KEY=VALUE
// per line). Read errors report as read_failed via Problems; syntax errors
// report as env_malformed. Values are never echoed in errors.
func LoadEnvFile(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, &readError{prefix: "read env file", err: err}
	}
	vars, err := ParseEnvFile(data)
	if err != nil {
		return nil, &envFileError{msg: fmt.Sprintf("env file %s: %v", path, err)}
	}
	return vars, nil
}

// ParseEnvFile parses the simple part of a systemd EnvironmentFile: one
// KEY=VALUE per line, blank lines and lines starting with '#' or ';' skipped,
// surrounding whitespace around KEY and unquoted VALUE trimmed, and one pair
// of surrounding single or double quotes removed from VALUE. Any line that
// cannot be parsed returns an error without echoing any value.
func ParseEnvFile(data []byte) (map[string]string, error) {
	out := make(map[string]string)
	lines := strings.Split(string(data), "\n")
	for i, raw := range lines {
		lineNum := i + 1
		line := strings.TrimSuffix(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed[0] == '#' || trimmed[0] == ';' {
			continue
		}
		key, val, ok := strings.Cut(trimmed, "=")
		if !ok {
			return nil, &envFileError{msg: fmt.Sprintf("line %d: expected KEY=VALUE", lineNum)}
		}
		key = strings.TrimRight(key, " \t")
		if !envVarName.MatchString(key) {
			return nil, &envFileError{msg: fmt.Sprintf("line %d: invalid variable name", lineNum)}
		}
		val = strings.TrimLeft(val, " \t")
		if len(val) > 0 && (val[0] == '"' || val[0] == '\'') {
			q := val[0]
			if len(val) < 2 || val[len(val)-1] != q {
				return nil, &envFileError{msg: fmt.Sprintf("line %d: unterminated quote for %s", lineNum, key)}
			}
			val = val[1 : len(val)-1]
		}
		out[key] = val
	}
	return out, nil
}

// LookupWithEnv returns a lookup function that checks overlay first and falls
// back to base (or os.LookupEnv when base is nil). It never calls os.Setenv.
func LookupWithEnv(overlay map[string]string, base func(string) (string, bool)) func(string) (string, bool) {
	if base == nil {
		base = os.LookupEnv
	}
	if len(overlay) == 0 {
		return base
	}
	return func(name string) (string, bool) {
		if v, ok := overlay[name]; ok {
			return v, true
		}
		return base(name)
	}
}
