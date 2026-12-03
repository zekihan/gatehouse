package oidclogin

import (
	"net/http"
	"slices"
	"testing"
)

func TestStripCookiesDropsCommaSeparatedGatehouseCookie(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "old and host-only cookies",
			in:   []string{"app=1; __Secure-gatehouse-session-user=a, __Host-gatehouse-flow-user=b", "__Host-gatehouse-session-admin=c; theme=dark"},
			want: []string{"app=1", "theme=dark"},
		},
		{
			name: "comma and space",
			in:   []string{"app=1, " + cookiePrefix + "session-user=test"},
			want: []string{"app=1"},
		},
		{
			name: "comma without space",
			in:   []string{"app=1," + cookiePrefix + "session-admin=test"},
			want: []string{"app=1"},
		},
		{
			name: "application cookie after reserved cookie",
			in:   []string{cookiePrefix + "flow-user=test, theme=dark"},
			want: []string{"theme=dark"},
		},
		{
			name: "mixed separators and multiple lines",
			in: []string{
				"app=1; " + cookiePrefix + "flow-user=test, theme=dark",
				cookiePrefix + "session-user=test," + cookiePrefix + "session-admin=test",
				"layout=wide",
			},
			want: []string{"app=1; theme=dark", "layout=wide"},
		},
		{
			name: "application value containing a comma",
			in:   []string{`labels="one,two"; ` + cookiePrefix + "session-user=test"},
			want: []string{`labels="one,two"`},
		},
		{
			name: "no application cookies",
			in:   []string{cookiePrefix + "session-user=test," + cookiePrefix + "session-admin=test"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			header := http.Header{"Cookie": tc.in}
			StripCookies(header)
			if got := header.Values("Cookie"); !slices.Equal(got, tc.want) {
				t.Errorf("Cookie headers = %q, want %q", got, tc.want)
			}
			if len(tc.want) == 0 && header["Cookie"] != nil {
				t.Error("empty Cookie header was retained")
			}
		})
	}
}
