package main

import "testing"

func TestNormURLDefaultPort(t *testing.T) {
	cases := map[string]string{
		"ptt1.example.com":             "https://ptt1.example.com:8443",
		"https://ptt1.example.com/":    "https://ptt1.example.com:8443",
		"https://ptt1.example.com:443": "https://ptt1.example.com:443",
		"https://100.64.0.5:9000":      "https://100.64.0.5:9000",
		"http://127.0.0.1:8080":        "http://127.0.0.1:8080",
		"http://host":                  "http://host",
	}
	for in, want := range cases {
		if got := normURL(in); got != want {
			t.Errorf("normURL(%q) = %q, want %q", in, got, want)
		}
	}
}
