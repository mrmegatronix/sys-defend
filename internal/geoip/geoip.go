package geoip

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// Record represents a GeoIP / ASN network block entry.
type Record struct {
	CIDR    string `json:"cidr"`
	Country string `json:"country"`
	City    string `json:"city,omitempty"`
	ASN     string `json:"asn,omitempty"`
	Org     string `json:"org,omitempty"`

	prefix netip.Prefix
}

// DB is an offline GeoIP lookup database with built-in RFC1918/Tailscale/loopback classification.
type DB struct {
	Loaded  bool
	Path    string
	Records []Record
}

var (
	tailscaleCGNAT = netip.MustParsePrefix("100.64.0.0/10")
	tailscaleIPv6  = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// Load reads an offline GeoIP database from JSON or CSV.
// CSV format: cidr,country,city,asn,org (header optional).
// JSON format: [{"cidr":"1.1.1.0/24","country":"AU","city":"Sydney","asn":"AS13335","org":"Cloudflare"}]
func Load(path string) (*DB, error) {
	if strings.TrimSpace(path) == "" {
		return &DB{Loaded: false}, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return &DB{Loaded: false, Path: path}, err
	}
	trimmed := strings.TrimSpace(string(raw))
	var recs []Record
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(raw, &recs); err != nil {
			return &DB{Loaded: false, Path: path}, fmt.Errorf("invalid geoip JSON: %w", err)
		}
	} else {
		r := csv.NewReader(strings.NewReader(trimmed))
		r.FieldsPerRecord = -1
		rows, err := r.ReadAll()
		if err != nil {
			return &DB{Loaded: false, Path: path}, fmt.Errorf("invalid geoip CSV: %w", err)
		}
		for i, row := range rows {
			if len(row) < 2 {
				continue
			}
			if i == 0 && strings.EqualFold(strings.TrimSpace(row[0]), "cidr") {
				continue
			}
			rec := Record{
				CIDR:    strings.TrimSpace(row[0]),
				Country: strings.TrimSpace(row[1]),
			}
			if len(row) > 2 {
				rec.City = strings.TrimSpace(row[2])
			}
			if len(row) > 3 {
				rec.ASN = strings.TrimSpace(row[3])
			}
			if len(row) > 4 {
				rec.Org = strings.TrimSpace(row[4])
			}
			recs = append(recs, rec)
		}
	}

	valid := make([]Record, 0, len(recs))
	for _, rec := range recs {
		pfx, err := netip.ParsePrefix(rec.CIDR)
		if err != nil {
			// Allow single IP without mask
			if addr, aerr := netip.ParseAddr(rec.CIDR); aerr == nil {
				pfx = netip.PrefixFrom(addr, addr.BitLen())
			} else {
				continue
			}
		}
		rec.prefix = pfx
		valid = append(valid, rec)
	}

	return &DB{
		Loaded:  true,
		Path:    path,
		Records: valid,
	}, nil
}

// Lookup resolves an IP string to a Record using longest-prefix match,
// falling back to built-in special-purpose / Tailscale / private network classification.
func (db *DB) Lookup(ipStr string) (Record, bool) {
	s := strings.Trim(strings.TrimSpace(ipStr), "[]")
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return Record{}, false
	}

	if db != nil && db.Loaded {
		var best Record
		bestBits := -1
		for _, rec := range db.Records {
			if rec.prefix.Contains(addr) && rec.prefix.Bits() > bestBits {
				best = rec
				bestBits = rec.prefix.Bits()
			}
		}
		if bestBits >= 0 {
			return best, true
		}
	}

	if addr.IsLoopback() {
		return Record{Country: "LOCAL", Org: "Loopback"}, true
	}
	if tailscaleCGNAT.Contains(addr) || tailscaleIPv6.Contains(addr) {
		return Record{Country: "TAILNET", Org: "Tailscale CGNAT/ULA"}, true
	}
	if addr.IsPrivate() || addr.IsLinkLocalUnicast() {
		return Record{Country: "PRIVATE", Org: "RFC1918/Link-Local"}, true
	}
	return Record{Country: "PUBLIC", Org: "Unmapped Public IP"}, true
}

// Format returns a compact display label like "AU (Sydney / AS13335 Cloudflare)".
func (r Record) Format() string {
	var extra []string
	if r.City != "" {
		extra = append(extra, r.City)
	}
	if r.ASN != "" {
		extra = append(extra, r.ASN)
	}
	if r.Org != "" {
		extra = append(extra, r.Org)
	}
	if len(extra) == 0 {
		return r.Country
	}
	return fmt.Sprintf("%s (%s)", r.Country, strings.Join(extra, " / "))
}
