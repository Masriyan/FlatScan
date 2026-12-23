package main

import "testing"

func TestRuleDomainBoundaries(t *testing.T) {
	for _, tc := range []struct {
		domain string
		match  bool
	}{
		{"EXAMPLE.test.", true},
		{"sub.example.test", true},
		{"notexample.test", false},
		{"example.test.other.test", false},
	} {
		t.Run(tc.domain, func(t *testing.T) {
			got := firstMatchingDomain([]string{tc.domain}, []string{"example.test"})
			if (got != "") != tc.match {
				t.Fatalf("match = %q, want match %v", got, tc.match)
			}
		})
	}
}
