package policy

import (
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestPolicyValidateCommandRuleSelectors(t *testing.T) {
	tests := []struct {
		name    string
		rule    CommandRule
		wantErr bool
	}{
		{
			name:    "missing command and context selectors",
			rule:    CommandRule{Name: "allow-all", Decision: "allow", Context: DefaultContext()},
			wantErr: true,
		},
		{
			name: "context-only selector",
			rule: CommandRule{
				Name:     "allow-direct",
				Decision: "allow",
				Context:  ContextConfig{MinDepth: 0, MaxDepth: 0},
			},
		},
		{
			// Explicit empty selector is a deliberate allow-all (used by shipped configs).
			name: "explicit empty commands is allow-all",
			rule: CommandRule{
				Name:     "allow-all",
				Commands: []string{},
				Decision: "allow",
				Context:  DefaultContext(),
			},
		},
		{
			name: "wildcard command selector",
			rule: CommandRule{
				Name:     "allow-all",
				Commands: []string{"*"},
				Decision: "allow",
				Context:  DefaultContext(),
			},
		},
		{
			name: "path command selector",
			rule: CommandRule{
				Name:     "allow-system-git",
				Commands: []string{"/usr/bin/git"},
				Decision: "allow",
				Context:  DefaultContext(),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := Policy{
				Version:      1,
				Name:         "test",
				CommandRules: []CommandRule{tt.rule},
			}
			err := p.Validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestLoadCommandRuleArgsPatternsOnly(t *testing.T) {
	p, err := LoadFromBytes([]byte(`
version: 1
name: args-only
command_rules:
  - name: allow-safe-args
    args_patterns: ['^--safe$']
    decision: allow
`))
	if err != nil {
		t.Fatalf("LoadFromBytes: %v", err)
	}
	engine, err := NewEngine(p, false, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		command string
		args    []string
		want    string
	}{
		{"first-tool", []string{"--safe"}, "allow"},
		{"second-tool", []string{"--safe"}, "allow"},
		{"first-tool", []string{"--unsafe"}, "deny"},
		{"--safe", nil, "deny"},
	} {
		for name, dec := range map[string]Decision{
			"command": engine.CheckCommand(tt.command, tt.args),
			"execve":  engine.CheckExecve(tt.command, tt.args, 1),
		} {
			if string(dec.EffectiveDecision) != tt.want {
				t.Errorf("%s(%q, %q) = %s, want %s", name, tt.command, tt.args, dec.EffectiveDecision, tt.want)
			}
		}
	}
}

func TestLoadRejectsEmptyCommandRule(t *testing.T) {
	_, err := LoadFromBytes([]byte(`
version: 1
name: empty-selector
command_rules:
  - name: allow-all
    decision: allow
`))
	if err == nil {
		t.Fatal("LoadFromBytes accepted a command rule without selectors")
	}
}

func TestDurationUnmarshal(t *testing.T) {
	var d duration
	if err := d.UnmarshalYAML(scalarNode("2s")); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.Duration != 2*time.Second {
		t.Fatalf("expected 2s, got %v", d.Duration)
	}
	if err := d.UnmarshalYAML(scalarNode("notadur")); err == nil {
		t.Fatalf("expected parse error")
	}
}

// scalarNode quickly builds a YAML scalar node for tests.
func scalarNode(v string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Value: v}
}
