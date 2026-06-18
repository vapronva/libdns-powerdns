package powerdns

import (
	"strings"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

func TestConvertNamesToAbsoluteCanonicalizesSvcParamOrderAndQuoting(t *testing.T) {
	in := []libdns.Record{
		libdns.ServiceBinding{
			Name:     "svc",
			TTL:      60 * time.Second,
			Scheme:   "https",
			Priority: 1,
			Target:   ".",
			Params: libdns.SvcParams{
				"key666":    {"foobar"},
				"ipv6hint":  {"2001:db8::1"},
				"alpn":      {"h2"},
				"mandatory": {"ipv4hint", "alpn"},
				"ipv4hint":  {"192.0.2.1", "192.0.2.2"},
				"ech":       {"Zm9vYmFy"},
			},
		},
	}
	out := convertNamesToAbsolute("example.org.", in)
	if len(out) != 1 {
		t.Fatalf("expected 1 record, got %d", len(out))
	}
	rr := out[0].RR()
	want := `1 . mandatory=alpn,ipv4hint alpn=h2 ipv4hint=192.0.2.1,192.0.2.2 ech="Zm9vYmFy" ipv6hint=2001:db8::1 key666="foobar"`
	if rr.Data != want {
		t.Fatalf("unexpected data: got %q want %q", rr.Data, want)
	}
}

func TestConvertNamesToAbsoluteEscapesSvcParamBackslash(t *testing.T) {
	in := []libdns.Record{
		libdns.ServiceBinding{
			Name:     "svc",
			TTL:      60 * time.Second,
			Scheme:   "https",
			Priority: 1,
			Target:   ".",
			Params: libdns.SvcParams{
				"key999": {`test\value`},
			},
		},
	}
	out := convertNamesToAbsolute("example.org.", in)
	rr := out[0].RR()
	if !strings.Contains(rr.Data, `key999="test\\value"`) {
		t.Fatalf("backslash not escaped in SVCB param: got %q", rr.Data)
	}
}

func TestConvertNamesToAbsoluteCanonicalizesCoreGenericKeys(t *testing.T) {
	in := []libdns.Record{
		libdns.ServiceBinding{
			Name:     "svc",
			TTL:      60 * time.Second,
			Scheme:   "https",
			Priority: 1,
			Target:   ".",
			Params: libdns.SvcParams{
				"key8": {},
				"key7": {"/dns-query{?dns}"},
				"key5": {"Zm9vYmFy"},
				"key2": {},
			},
		},
	}
	out := convertNamesToAbsolute("example.org.", in)
	if len(out) != 1 {
		t.Fatalf("expected 1 record, got %d", len(out))
	}
	rr := out[0].RR()
	want := `1 . no-default-alpn ech="Zm9vYmFy" key7="/dns-query{?dns}" key8`
	if rr.Data != want {
		t.Fatalf("unexpected data: got %q want %q", rr.Data, want)
	}
}

func TestConvertNamesToAbsoluteRawSVCBPassesThrough(t *testing.T) {
	for _, tc := range []struct{ name, data string }{
		{"order left to powerdns", "1 . ipv4hint=192.0.2.1 alpn=h2"},
		{"escaped backslash preserved", `1 . key99="/path\\subdir"`},
		{"generic key7 not renamed", `1 . key7="/dns{?dns}"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := convertNamesToAbsolute("example.org.", []libdns.Record{
				libdns.RR{Name: "svc", Type: "HTTPS", Data: tc.data},
			})
			if got := out[0].RR().Data; got != tc.data {
				t.Fatalf("raw RR not passed through: got %q want %q", got, tc.data)
			}
		})
	}
}

func TestParseZoneRecordSVCBPreservesBackslash(t *testing.T) {
	const stored = `1 . key99="/path\\subdir"`
	rec := parseZoneRecord("example.org", "svc.example.org.", "HTTPS", 3600, stored)
	if _, isSB := rec.(libdns.ServiceBinding); isSB {
		t.Fatalf("SVCB must not be parsed to ServiceBinding (libdns drops backslashes); got %T", rec)
	}
	if got := rec.RR().Data; got != stored {
		t.Fatalf("read corrupted SVCB data: got %q want %q", got, stored)
	}
}

func TestConvertNamesToAbsoluteSanitizesLowercaseTXTAndSPF(t *testing.T) {
	tests := []struct {
		name     string
		recType  string
		data     string
		wantData string
	}{
		{"lowercase txt", "txt", "foo", `"foo"`},
		{"SPF", "SPF", "v=spf1 -all", `"v=spf1 -all"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := []libdns.Record{libdns.RR{Name: "a", Type: tt.recType, Data: tt.data}}
			out := convertNamesToAbsolute("example.org.", in)
			rr := out[0].RR()
			if rr.Data != tt.wantData {
				t.Errorf("got %q, want %q", rr.Data, tt.wantData)
			}
		})
	}
}
