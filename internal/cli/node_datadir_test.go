package cli

import (
	"reflect"
	"strings"
	"testing"
)

func TestTakeDataDir(t *testing.T) {
	cases := []struct {
		name    string
		in      []string
		dir     string
		rest    []string
		wantErr bool
	}{
		{"absent", []string{"run"}, "", []string{"run"}, false},
		{"before verb", []string{"--data-dir", `D:\oa data`, "run"}, `D:\oa data`, []string{"run"}, false},
		{"after verb", []string{"run", "--data-dir", `D:\oa data`}, `D:\oa data`, []string{"run"}, false},
		{"equals form", []string{"run", `--data-dir=D:\oa`}, `D:\oa`, []string{"run"}, false},
		{"trailing without value", []string{"run", "--data-dir"}, "", nil, true},
		{"empty value", []string{"run", "--data-dir="}, "", nil, true},
	}
	for _, tc := range cases {
		dir, rest, err := takeDataDir(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("%s: expected an error", tc.name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: unexpected error %v", tc.name, err)
		}
		if dir != tc.dir || !reflect.DeepEqual(rest, tc.rest) {
			t.Fatalf("%s: got dir=%q rest=%v, want dir=%q rest=%v", tc.name, dir, rest, tc.dir, tc.rest)
		}
	}
}

func TestWinRunCommandPinsDataDir(t *testing.T) {
	got := winRunCommand(`D:\outboundall\OutboundAll.exe`, `D:\outboundall\data`)
	want := `"D:\outboundall\OutboundAll.exe" node run --data-dir "D:\outboundall\data"`
	if got != want {
		t.Fatalf("Run value = %q, want %q", got, want)
	}
	if !strings.Contains(got, "--data-dir") {
		t.Fatalf("Run value must carry --data-dir: %q", got)
	}
}
