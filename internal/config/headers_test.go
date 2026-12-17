package config

import "testing"

func TestEdgeHeadersAreReserved(t *testing.T) {
	for _, name := range []string{"x-noqer-edge-auth", "x-noqer-edge-kex-group", "x-noqer-edge-anything"} {
		if !ReservedHeader(name) {
			t.Errorf("%s is not reserved", name)
		}
	}
	if ReservedHeader("x-noqer-other") {
		t.Error("x-noqer-other is reserved")
	}
}
