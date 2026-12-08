package main

import "testing"

func TestInSessionMarkerEarned(t *testing.T) {
	tests := []struct {
		name           string
		marker         string
		seccompFilters int
		want           bool
	}{
		{"marker with inherited filter", "1", 1, true},
		{"marker without inherited filter", "1", 0, false},
		{"no marker with inherited filter", "", 1, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := inSessionMarkerEarned(tt.marker, tt.seccompFilters)
			if got != tt.want {
				t.Errorf("inSessionMarkerEarned(%q, %d) = %v, want %v", tt.marker, tt.seccompFilters, got, tt.want)
			}
		})
	}
}
