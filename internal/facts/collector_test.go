package facts

import "testing"

func TestIsExposedAddress(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"0.0.0.0", true},
		{"::", true},
		{"*", true},
		{"0.0.0.0%eth0", true},
		{"fe80::1%eth0", true},
		{"192.168.1.50", true},
		{"127.0.0.1", false},
		{"127.0.0.53", false},
		{"::1", false},
		{"[::1]", false},
		{"localhost", false},
	}
	for _, tc := range cases {
		if got := IsExposedAddress(tc.addr); got != tc.want {
			t.Errorf("IsExposedAddress(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}
