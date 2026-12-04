package tls

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"strings"
	"time"

	"erspan-generator/internal/analysis"
)

const maxCertNames = 4 // SAN DNS names turned into hostname hints

// Cert describes the leaf certificate of a Certificate message.
type Cert struct {
	Subject       string    `json:"subject"`
	Issuer        string    `json:"issuer"`
	SubjectSerial string    `json:"subject_serial,omitempty"` // subject serialNumber attribute (2.5.4.5)
	DNSNames      []string  `json:"dns_names,omitempty"`
	IPs           []string  `json:"ips,omitempty"`
	NotAfter      time.Time `json:"not_after"`
	SelfSigned    bool      `json:"self_signed,omitempty"`
	Chain         int       `json:"chain"` // certificates in the message
}

// Extended-validation subject attributes: their serialNumber is a company
// registration number, not a device serial.
var evOIDs = []asn1.ObjectIdentifier{
	{2, 5, 4, 15}, // businessCategory
	{1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 1}, {1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 2}, {1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 3},
}

// parseCertificates decodes a TLS 1.0-1.2 Certificate message body (TLS 1.3
// certificates are encrypted) and returns its leaf.
func parseCertificates(b []byte) (*x509.Certificate, int, bool) {
	if len(b) < 3 {
		return nil, 0, false
	}
	list := b[3:min(3+u24(b), len(b))]
	var leaf []byte
	n := 0
	for len(list) >= 3 {
		l := u24(list)
		if l > len(list)-3 {
			break
		}
		if n == 0 {
			leaf = list[3 : 3+l]
		}
		n++
		list = list[3+l:]
	}
	if leaf == nil {
		return nil, n, n == 0 && u24(b) == 0 // an empty list (client without a cert) is valid
	}
	c, err := x509.ParseCertificate(leaf)
	if err != nil {
		return nil, n, false
	}
	return c, n, true
}

func describe(c *x509.Certificate, chain int) *Cert {
	d := &Cert{Subject: analysis.Text(c.Subject.String()), Issuer: analysis.Text(c.Issuer.String()),
		SubjectSerial: analysis.Text(c.Subject.SerialNumber), NotAfter: c.NotAfter.UTC(),
		SelfSigned: bytes.Equal(c.RawSubject, c.RawIssuer), Chain: chain}
	for _, n := range c.DNSNames[:min(len(c.DNSNames), 16)] {
		d.DNSNames = append(d.DNSNames, analysis.Text(n))
	}
	for _, ip := range c.IPAddresses[:min(len(c.IPAddresses), 16)] {
		d.IPs = append(d.IPs, ip.String())
	}
	return d
}

// certHints attributes a certificate to the endpoint that presented it.
// SAN DNS names and the CN name the host. A subject serialNumber outside EV
// certificates is a device serial (IEEE 802.1AR IDevIDs, most device
// certificates). The vendor is the subject O of a self-signed certificate,
// or the issuing CA's O for an IDevID-style one (manufacturer CA).
func certHints(res *analysis.Result, subj analysis.AssetRef, c *x509.Certificate) {
	names := 0
	for _, n := range c.DNSNames {
		if names < maxCertNames && !strings.HasPrefix(n, "*.") {
			res.Hint(subj, "hostname", n, "tls.cert.san", 50)
			names++
		}
	}
	if cn := c.Subject.CommonName; cn != "" && !strings.HasPrefix(cn, "*.") && !containsFold(c.DNSNames, cn) {
		if strings.Contains(cn, ".") && !strings.ContainsAny(cn, " /") {
			res.Hint(subj, "hostname", cn, "tls.cert.cn", 40)
		} else {
			res.Hint(subj, "device_name", cn, "tls.cert.cn", 40)
		}
	}
	ev := false
	for _, a := range c.Subject.Names {
		for _, o := range evOIDs {
			ev = ev || a.Type.Equal(o)
		}
	}
	serial := c.Subject.SerialNumber != "" && !ev
	if serial {
		res.Hint(subj, "serial", c.Subject.SerialNumber, "tls.cert.serial", 60)
	}
	selfSigned := bytes.Equal(c.RawSubject, c.RawIssuer)
	switch {
	case selfSigned && len(c.Subject.Organization) > 0:
		res.Hint(subj, "vendor", c.Subject.Organization[0], "tls.cert.o", 40)
	case !selfSigned && serial && len(c.Issuer.Organization) > 0:
		res.Hint(subj, "vendor", c.Issuer.Organization[0], "tls.cert.issuer-o", 50)
	}
}

func containsFold(l []string, s string) bool {
	for _, x := range l {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

func u24(b []byte) int { return int(b[0])<<16 | int(b[1])<<8 | int(b[2]) }
