package config

// Risk is one instance a RiskRule finds in a config, or a warning about an
// edit. Subject identifies what it is about (a carrier, a source prefix, a
// switch node) within its code.
type Risk struct {
	Code    string
	Subject string
	Key     string // dotted config key of the subject
	Message string // may echo config values; the caller redacts it
}

// RiskRule finds the instances of one risk in a config.
type RiskRule struct {
	Code  string
	Check func(*Config) []Risk
}

// RiskRules are the guardrails on an edit of the file.
var RiskRules []RiskRule

// EditRisks compares a config with its edited form. raised are the risks
// next has and old does not, by code and subject, so a risk the file already
// carries never blocks an unrelated edit. old is nil when the file did not
// validate before the edit, and then every risk of next is raised. warnings
// never block.
func EditRisks(old, next *Config) (raised, warnings []Risk) {
	type instance struct{ code, subject string }
	for _, rule := range RiskRules {
		had := map[instance]bool{}
		if old != nil {
			for _, r := range rule.Check(old) {
				had[instance{rule.Code, r.Subject}] = true
			}
		}
		for _, r := range rule.Check(next) {
			if !had[instance{rule.Code, r.Subject}] {
				r.Code = rule.Code
				raised = append(raised, r)
			}
		}
	}
	return raised, warnings
}
