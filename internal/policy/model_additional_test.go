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
