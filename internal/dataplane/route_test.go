package dataplane

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNormalizedPathTrailingSlash(t *testing.T) {
	for _, tc := range []struct {
		name, target, want string
	}{
		{name: "root", target: "/", want: "/"},
		{name: "file", target: "/catalog", want: "/catalog"},
		{name: "directory", target: "/catalog/", want: "/catalog/"},
		{name: "directory after cleanup", target: "/./catalog/", want: "/catalog/"},
		{name: "directory name with dot", target: "/catalog.v2/", want: "/catalog.v2/"},
		{name: "empty segment", target: "/catalog//", want: "/catalog"},
		{name: "current directory", target: "/catalog/./", want: "/catalog"},
		{name: "parent directory", target: "/catalog/archive/../", want: "/catalog"},
		{name: "encoded current directory", target: "/catalog/%2e/", want: "/catalog"},
		{name: "encoded parent directory", target: "/catalog/archive/%2E%2e/", want: "/catalog"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.target, nil)
			got, valid := normalizedPath(req)
			if !valid || got != tc.want {
				t.Errorf("normalizedPath = (%q, %v), want (%q, true)", got, valid, tc.want)
			}
		})
	}
}
