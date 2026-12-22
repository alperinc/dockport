// Package report writes connection, DNS and usage data as JSON or CSV.
package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"dockport/internal/history"
	"dockport/internal/tracker"
)

// Format is json or csv.
type Format string

const (
	JSON Format = "json"
	CSV  Format = "csv"
)

// ParseFormat validates a format string.
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(s) {
	case "", "json":
		return JSON, nil
	case "csv":
		return CSV, nil
	}
	return "", fmt.Errorf("bilinmeyen biçim %q (json|csv)", s)
}

// ContentType returns the MIME type.
func (f Format) ContentType() string {
	if f == CSV {
		return "text/csv; charset=utf-8"
	}
	return "application/json; charset=utf-8"
}

// safe neutralises spreadsheet formula injection (CSV opened in Excel).
func safe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func ts(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

func newCSV(w io.Writer, header []string) (*csv.Writer, error) {
	// UTF-8 BOM so Excel shows non-ASCII characters (ç, ş, ğ…) correctly.
	if _, err := w.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		return nil, err
	}
	cw := csv.NewWriter(w)
	return cw, cw.Write(header)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// Flows writes connections.
func Flows(w io.Writer, f Format, flows []*tracker.Flow) error {
	if f == JSON {
		return writeJSON(w, flows)
	}
	cw, err := newCSV(w, []string{"id", "started", "ended", "duration_ms", "protocol", "direction", "local_ip", "local_port",
		"remote_ip", "remote_port", "domain", "bytes_sent", "bytes_recv", "pid", "app_name", "app_path", "source", "country", "asn", "as_org", "lists"})
	if err != nil {
		return err
	}
	for _, x := range flows {
		ended, dur := "", ""
		if x.Ended != nil {
			ended = ts(*x.Ended)
			dur = strconv.FormatInt(x.Ended.Sub(x.Started).Milliseconds(), 10)
		}
		_ = cw.Write([]string{strconv.FormatInt(x.ID, 10), ts(x.Started), ended, dur, x.Protocol, string(x.Direction),
			x.Local.Addr().String(), strconv.Itoa(int(x.Local.Port())), x.Remote.Addr().String(), strconv.Itoa(int(x.Remote.Port())),
			safe(x.Domain), strconv.FormatUint(x.BytesSent, 10), strconv.FormatUint(x.BytesRecv, 10),
			strconv.Itoa(x.Process.PID), safe(x.Process.Name), safe(x.Process.Path), x.Source,
			x.Country, asn(x.ASN), safe(x.Org), strings.Join(x.Lists, " ")})
	}
	cw.Flush()
	return cw.Error()
}

// DNS writes DNS records.
func DNS(w io.Writer, f Format, recs []*tracker.DNSRecord) error {
	if f == JSON {
		return writeJSON(w, recs)
	}
	cw, err := newCSV(w, []string{"id", "time", "domain", "qtype", "status", "ips", "cnames", "pid", "app_name", "app_path", "lists"})
	if err != nil {
		return err
	}
	for _, r := range recs {
		_ = cw.Write([]string{strconv.FormatInt(r.ID, 10), ts(r.Time), safe(r.Domain), strconv.Itoa(int(r.QType)),
			strconv.Itoa(int(r.Status)), strings.Join(r.IPs, " "), safe(strings.Join(r.CNAMEs, " ")),
			strconv.Itoa(r.Process.PID), safe(r.Process.Name), safe(r.Process.Path), strings.Join(r.Lists, " ")})
	}
	cw.Flush()
	return cw.Error()
}

// Usage writes per-application usage.
func Usage(w io.Writer, f Format, us []*history.AppUsage) error {
	if f == JSON {
		return writeJSON(w, us)
	}
	cw, err := newCSV(w, []string{"app_name", "app_path", "connections", "bytes_sent", "bytes_recv"})
	if err != nil {
		return err
	}
	for _, u := range us {
		_ = cw.Write([]string{safe(u.Name), safe(u.Path), strconv.FormatInt(u.Connections, 10),
			strconv.FormatInt(u.BytesSent, 10), strconv.FormatInt(u.BytesRecv, 10)})
	}
	cw.Flush()
	return cw.Error()
}

func asn(n uint32) string {
	if n == 0 {
		return ""
	}
	return "AS" + strconv.FormatUint(uint64(n), 10)
}
