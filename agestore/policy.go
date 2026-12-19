package agestore

import (
	"context"
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strconv"
	"unicode/utf8"

	"github.com/jfardello/sshx/agestore/internal/agecrypto"
	"github.com/jfardello/sshx/agestore/internal/format"
	"go.yaml.in/yaml/v3"
)

// Policy holds administrator recipients and creation rules in match order.
type Policy struct {
	Version int      `json:"version"`
	Admins  []string `json:"admins"`
	Rules   []Rule   `json:"rules"`
}

// Rule matches logical paths using Go regular expression syntax. Its
// recipients share access with the administrators in the policy.
type Rule struct {
	ID         string   `json:"id"`
	Path       string   `json:"path"`
	Recipients []string `json:"recipients"`
}

// Placement describes the effective recipients for a matched creation rule.
type Placement struct {
	RuleID     string
	Recipients []string
	Digest     Digest
}

// CreationPolicy is a validated immutable policy. CompilePolicy detaches its
// contents from the supplied Policy.
type CreationPolicy struct {
	policy    Policy
	canonical []byte
	rules     []compiledRule
}

type compiledRule struct {
	path      *regexp.Regexp
	placement Placement
}

var ruleIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// ParsePolicy reads one strict YAML policy and compiles its creation rules.
func ParsePolicy(ctx context.Context, r io.Reader) (*CreationPolicy, error) {
	data, err := readFormat(ctx, r, MaxPolicyBytes)
	if err != nil {
		return nil, err
	}
	doc, err := format.DecodeYAML(data)
	if err != nil {
		return nil, err
	}
	fields, err := format.YAMLFields(doc, "version", "admins", "rules")
	if err != nil {
		return nil, err
	}
	versionNode := fields["version"]
	if !format.IsYAML(versionNode, yaml.ScalarNode, "!!int") {
		return nil, ErrInvalidFormat
	}
	version, err := strconv.Atoi(versionNode.Value)
	if err != nil || strconv.Itoa(version) != versionNode.Value {
		return nil, ErrInvalidFormat
	}
	if version != Version {
		return nil, ErrVersion
	}
	admins, err := format.YAMLStrings(fields["admins"], MaxAdmins)
	if err != nil {
		return nil, err
	}
	rulesNode := fields["rules"]
	if !format.IsYAML(rulesNode, yaml.SequenceNode, "!!seq") {
		return nil, ErrInvalidFormat
	}
	if len(rulesNode.Content) > MaxRules {
		return nil, ErrTooLarge
	}
	policy := Policy{Version: version, Admins: admins, Rules: make([]Rule, 0, len(rulesNode.Content))}
	for _, node := range rulesNode.Content {
		rule, err := format.YAMLFields(node, "id", "path", "recipients")
		if err != nil {
			return nil, err
		}
		if !format.IsYAML(rule["id"], yaml.ScalarNode, "!!str") || !format.IsYAML(rule["path"], yaml.ScalarNode, "!!str") {
			return nil, ErrInvalidFormat
		}
		recipients, err := format.YAMLStrings(rule["recipients"], MaxRuleRecipients)
		if err != nil {
			return nil, err
		}
		policy.Rules = append(policy.Rules, Rule{rule["id"].Value, rule["path"].Value, recipients})
	}
	return CompilePolicy(ctx, policy)
}

// CompilePolicy validates a programmatic policy and builds its canonical form.
func CompilePolicy(ctx context.Context, policy Policy) (*CreationPolicy, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if policy.Version != Version {
		return nil, ErrVersion
	}
	if len(policy.Rules) > MaxRules {
		return nil, ErrTooLarge
	}
	if len(policy.Admins) == 0 {
		return nil, ErrInvalidFormat
	}
	verified := make(map[string]bool)
	admins, err := validateRecipients(ctx, policy.Admins, MaxAdmins, verified)
	if err != nil {
		return nil, err
	}
	canonical := Policy{Version: Version, Admins: admins, Rules: make([]Rule, 0, len(policy.Rules))}
	compiled := &CreationPolicy{rules: make([]compiledRule, 0, len(policy.Rules))}
	seen := make(map[string]bool)
	regexBytes := 0
	for _, rule := range policy.Rules {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(rule.Path) > MaxPolicyBytes-regexBytes {
			return nil, ErrTooLarge
		}
		if !validRuleID(rule.ID) || seen[rule.ID] || !utf8.ValidString(rule.Path) {
			return nil, ErrInvalidFormat
		}
		regexBytes += len(rule.Path)
		seen[rule.ID] = true
		path, err := regexp.Compile(rule.Path)
		if err != nil {
			return nil, ErrInvalidFormat
		}
		recipients, err := validateRecipients(ctx, rule.Recipients, MaxRuleRecipients, verified)
		if err != nil {
			return nil, err
		}
		canonical.Rules = append(canonical.Rules, Rule{rule.ID, rule.Path, recipients})
		union := append(slices.Clone(admins), recipients...)
		slices.Sort(union)
		union = slices.Compact(union)
		compiled.rules = append(compiled.rules, compiledRule{path, Placement{rule.ID, union, hashRecipients(union)}})
	}
	compiled.policy = canonical
	compiled.canonical, err = marshalFormat(canonical, MaxPolicyBytes)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return compiled, nil
}

func validateRecipients(ctx context.Context, values []string, max int, verified map[string]bool) ([]string, error) {
	if len(values) > max {
		return nil, ErrTooLarge
	}
	out := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if seen[value] {
			return nil, ErrInvalidFormat
		}
		if !verified[value] {
			if !agecrypto.ValidRecipient(value) {
				return nil, ErrInvalidFormat
			}
			verified[value] = true
		}
		seen[value] = true
		out = append(out, value)
	}
	slices.Sort(out)
	return out, nil
}

func validRuleID(id string) bool {
	return ruleIDPattern.MatchString(id) && id != "." && id != ".."
}

// Match returns the first matching creation rule and a detached recipient list.
func (p *CreationPolicy) Match(path string) (Placement, error) {
	if err := ValidatePath(path); err != nil {
		return Placement{}, err
	}
	rule := p.matchRule(path)
	if rule == nil {
		return Placement{}, ErrUnmatchedPath
	}
	result := rule.placement
	result.Recipients = slices.Clone(result.Recipients)
	return result, nil
}

func (p *CreationPolicy) matchRule(path string) *compiledRule {
	for i := range p.rules {
		if p.rules[i].path.MatchString(path) {
			return &p.rules[i]
		}
	}
	return nil
}

// Canonical returns a detached copy of the canonical policy JSON.
func (p *CreationPolicy) Canonical() []byte { return slices.Clone(p.canonical) }

func (p *CreationPolicy) Digest() Digest { return Hash(p.canonical) }

// Policy returns a detached copy of the validated policy's normalized fields.
func (p *CreationPolicy) Policy() Policy {
	out := p.policy
	out.Admins = slices.Clone(out.Admins)
	out.Rules = slices.Clone(out.Rules)
	for i := range out.Rules {
		out.Rules[i].Recipients = slices.Clone(out.Rules[i].Recipients)
	}
	return out
}

// hashRecipients takes a sorted, nonempty list of canonical X25519 recipients.
func hashRecipients(recipients []string) Digest {
	data, _ := json.Marshal(recipients) // A slice of strings always marshals.
	return Hash(data)
}
