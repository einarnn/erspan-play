// Package all lists every protocol parser. Parsers are registered explicitly
// here (no init() side effects) so the set is visible in one place.
package all

import (
	"erspan-generator/internal/analysis"
	"erspan-generator/internal/analysis/parsers/bacnet"
	"erspan-generator/internal/analysis/parsers/cdp"
	"erspan-generator/internal/analysis/parsers/dhcp"
	"erspan-generator/internal/analysis/parsers/dicom"
	"erspan-generator/internal/analysis/parsers/dns"
	"erspan-generator/internal/analysis/parsers/hl7"
	"erspan-generator/internal/analysis/parsers/lldp"
	"erspan-generator/internal/analysis/parsers/modbus"
	"erspan-generator/internal/analysis/parsers/radius"
	"erspan-generator/internal/analysis/parsers/tls"
	"erspan-generator/internal/refdata"
)

// Names lists every parser's protocol name, in registration order.
func Names() []string {
	var n []string
	for _, p := range Parsers(nil) { // constructors only store db
		n = append(n, p.Name())
	}
	return n
}

// Parsers returns a fresh instance of every parser; db supplies registry
// lookups (IANA enterprise numbers, BACnet vendors, DICOM UID roots).
func Parsers(db *refdata.DB) []analysis.Parser {
	return []analysis.Parser{
		lldp.New(),
		cdp.New(),
		dhcp.New(db),
		dns.New(),
		radius.New(),
		bacnet.New(db),
		modbus.New(),
		hl7.New(),
		dicom.New(db),
		tls.New(),
	}
}
