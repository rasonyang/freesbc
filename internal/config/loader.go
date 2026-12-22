package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"

	"github.com/goccy/go-yaml"
)

// LoadSnapshot reads the file at path once and parses those bytes, so sum,
// their Sum, always belongs to the config or the error returned with it. sum
// is empty when the file could not be read. A panic in the parser is an error
// (noPanic).
func LoadSnapshot(path string) (cfg *Config, sum string, err error) {
	data, err := ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	err = noPanic("config parser", func() (err error) {
		cfg, err = Parse(data)
		return err
	})
	return cfg, Sum(data), err
}

// Sum is the SHA-256 of a config file's bytes in lower-case hex.
func Sum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// ReadFile reads the config file at path without parsing it.
func ReadFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, &readError{prefix: "read config", err: err}
	}
	return data, nil
}

// Parse strictly unmarshals the raw YAML (unknown keys are errors), then
// expands ${ENV_VAR} references in the decoded string fields, applies
// defaults, and validates.
//
// Expansion runs after unmarshalling, not on the raw bytes, so that: (a)
// parse errors never echo secret values, only the literal ${VAR} text the
// user wrote; (b) ${VAR} inside YAML comments is inert; (c) secrets containing
// quotes or newlines survive verbatim.
//
// Secrets are expanded into memory only: callers must never write the
// expanded form back to disk.
//
// Parse never panics on any input, because the reload goroutine (Watch) runs
// it on whatever an operator saved.
func Parse(data []byte) (*Config, error) {
	return ParseWithEnv(data, os.LookupEnv)
}

// ParseWithEnv is Parse with a caller-supplied ${VAR} lookup function; nil is
// os.LookupEnv.
func ParseWithEnv(data []byte, lookup func(string) (string, bool)) (*Config, error) {
	var c Config
	if err := unmarshalStrict(data, &c); err != nil {
		return nil, err
	}
	if err := expandEnv(&c, lookup); err != nil {
		return nil, err
	}
	withDefaults(&c)
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("invalid config:\n%w", err)
	}
	return &c, nil
}

const decoderPanicMsg = "malformed YAML (the decoder failed on this input; check tags such as !foo and indentation)"

// unmarshalStrict is the strict YAML step. goccy/go-yaml v1.19.2 panics on
// some malformed tags (a nil dereference in ast.(*ArrayNodeIter).Len), so a
// panic from the decoder becomes a parse error. The recovered value is not
// echoed: it is an internal decoder message, not something the operator wrote.
func unmarshalStrict(data []byte, c *Config) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = &parseError{
				text: "parse config: " + decoderPanicMsg,
				raw:  decoderPanicMsg,
			}
		}
	}()
	if uerr := yaml.UnmarshalWithOptions(data, c, yaml.Strict()); uerr != nil {
		return &parseError{
			text: fmt.Sprintf("parse config:\n%s", yaml.FormatError(uerr, false, true)),
			raw:  uerr.Error(),
			err:  uerr,
		}
	}
	return nil
}
