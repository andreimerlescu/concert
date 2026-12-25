package configfile

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestParseByteSize(t *testing.T) {
	valid := []struct {
		in   string
		want int64
	}{
		{"0", 0},
		{"0B", 0},
		{"0M", 0},
		{"off", 0},
		{"OFF", 0},
		{" Off ", 0},
		{"1", 1},
		{"512B", 512},
		{"1048576", 1048576},
		{"64K", 64 << 10},
		{"64k", 64 << 10},
		{"64KB", 64 << 10},
		{"64KiB", 64 << 10},
		{"10M", 10 << 20},
		{"10m", 10 << 20},
		{"10MB", 10 << 20},
		{"10MiB", 10 << 20},
		{"2G", 2 << 30},
		{"2GB", 2 << 30},
		{"2GiB", 2 << 30},
		{"1T", 1 << 40},
		{"1TB", 1 << 40},
		{"1TiB", 1 << 40},
	}
	for _, tc := range valid {
		got, err := ParseByteSize(tc.in)
		if err != nil {
			t.Errorf("ParseByteSize(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseByteSize(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"-1",
		"-10M",
		"+10M",
		"1.5M",
		"10X",
		"10Mi",
		"MB",
		"abc",
		"10 M",
		"9999999999999999999999999",
		"9223372036854775807K",
		"9223372036854775808",
		"10000000T",
	}
	for _, in := range invalid {
		if got, err := ParseByteSize(in); err == nil {
			t.Errorf("ParseByteSize(%q) = %d, want error", in, got)
		}
	}
}

func TestConcertfile_MaxBodyBytesRoundTrip(t *testing.T) {
	src := `
{
    listen :443
    max_body_bytes 10M
}

a.example.com {
    upstream http://127.0.0.1:3000
    max_body_bytes 2M
    route /upload {
        max_body_bytes 50M
    }
    route /unlimited {
        max_body_bytes off
    }
    route /tiny {
        bypass on
        max_body_bytes 64K
    }
}

b.example.com {
    upstream http://127.0.0.1:3001
    max_body_bytes off
}
`
	f, err := ParseConcertfile([]byte(src))
	if err != nil {
		t.Fatalf("ParseConcertfile: %v", err)
	}
	if f.Global.MaxBodyBytes != "10M" {
		t.Fatalf("Global.MaxBodyBytes = %q, want 10M", f.Global.MaxBodyBytes)
	}
	if f.Sites[0].MaxBodyBytes != "2M" {
		t.Fatalf("Sites[0].MaxBodyBytes = %q, want 2M", f.Sites[0].MaxBodyBytes)
	}
	if len(f.Sites[0].Routes) != 3 {
		t.Fatalf("len(Sites[0].Routes) = %d, want 3", len(f.Sites[0].Routes))
	}
	wantRoutes := []string{"50M", "off", "64K"}
	for i, want := range wantRoutes {
		if got := f.Sites[0].Routes[i].MaxBodyBytes; got != want {
			t.Fatalf("Sites[0].Routes[%d].MaxBodyBytes = %q, want %q", i, got, want)
		}
	}
	if f.Sites[1].MaxBodyBytes != "off" {
		t.Fatalf("Sites[1].MaxBodyBytes = %q, want off", f.Sites[1].MaxBodyBytes)
	}

	formatted := FormatConcertfile(f)
	if !strings.Contains(formatted, "max_body_bytes 10M") ||
		!strings.Contains(formatted, "max_body_bytes 50M") ||
		!strings.Contains(formatted, "max_body_bytes off") {
		t.Fatalf("formatted Concertfile missing max_body_bytes directives:\n%s", formatted)
	}

	f2, err := ParseConcertfile([]byte(formatted))
	if err != nil {
		t.Fatalf("round-trip ParseConcertfile: %v", err)
	}
	j1, _ := json.Marshal(f)
	j2, _ := json.Marshal(f2)
	if string(j1) != string(j2) {
		t.Fatalf("round-trip mismatch:\n got: %s\nwant: %s", j2, j1)
	}

	f3, err := ParseJSON(j1)
	if err != nil {
		t.Fatalf("ParseJSON: %v", err)
	}
	j3, _ := json.Marshal(f3)
	if string(j3) != string(j1) {
		t.Fatalf("JSON round-trip mismatch:\n got: %s\nwant: %s", j3, j1)
	}
}

func TestConcertfile_MaxBodyBytesInvalid(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{
			name: "invalid global",
			src:  "{ max_body_bytes -5M }\nexample.com { upstream http://127.0.0.1:3000 }\n",
		},
		{
			name: "invalid site",
			src:  "example.com { upstream http://127.0.0.1:3000\n max_body_bytes 12XB }\n",
		},
		{
			name: "invalid route",
			src:  "example.com { upstream http://127.0.0.1:3000\n route /api { max_body_bytes 1.5M } }\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseConcertfile([]byte(tc.src)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func FuzzParseByteSize(f *testing.F) {
	for _, seed := range []string{"", "0", "off", "1024", "64K", "10M", "2GiB", "-1", "99999999999999999999G", "1.5M", "10X"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		n, err := ParseByteSize(raw)
		if err == nil && (n < 0 || n > math.MaxInt64) {
			t.Fatalf("ParseByteSize(%q) returned invalid size %d", raw, n)
		}
	})
}
