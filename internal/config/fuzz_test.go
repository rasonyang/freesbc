package config

import "testing"

// FuzzAuditConfigParse: Parse on arbitrary YAML must return an error,
// never panic.
func FuzzAuditConfigParse(f *testing.F) {
	f.Add([]byte(minimalYAML))
	f.Add([]byte("public: { ip: 1.2.3.4 }\nprivate: { ip: 10.0.0.1 }\nedge:\n  switch: [10.0.0.2:5060]\n  listen: { udp: 5060, wss: 443 }\n  carriers: { a: sip.example.com, b: \"[::1]:5070\" }\n  carrier_sources: [10.0.0.0/8]\ntls: { cert: a, key: b }\nadmin: { listen: 127.0.0.1:8080, password_hash: x }\n"))
	f.Add([]byte("peers: {}\nlisten:\n  sip: [udp://0.0.0.0:5060]\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Parse(data)
	})
}
