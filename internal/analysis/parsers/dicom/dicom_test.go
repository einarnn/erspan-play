package dicom

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/analysis/parsertest"
	"erspan-generator/internal/config"
	"erspan-generator/internal/refdata"
	"erspan-generator/internal/testutil"
)

// --- encoders ---

func pdu(typ byte, body []byte) []byte {
	b := []byte{typ, 0}
	b = binary.BigEndian.AppendUint32(b, uint32(len(body)))
	return append(b, body...)
}

func item(typ byte, v []byte) []byte {
	b := []byte{typ, 0}
	b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
	return append(b, v...)
}

func pad16(s string) []byte { return []byte((s + strings.Repeat(" ", 16))[:16]) }

func cat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func even(s string) []byte {
	if len(s)%2 == 1 {
		s += "\x00"
	}
	return []byte(s)
}

const (
	ctImage   = "1.2.840.10008.5.1.4.1.1.2"
	verify    = "1.2.840.10008.1.1"
	explicit  = "1.2.840.10008.1.2.1"
	geImplUID = "1.2.840.113619.6.374"
	dcmtkUID  = "1.2.276.0.7230010.3.0.3.6.8"
)

func assoc(typ byte, called, calling string, pcs [][]byte, implUID, implVer string, extra ...[]byte) []byte {
	body := cat([]byte{0, 1, 0, 0}, pad16(called), pad16(calling), make([]byte, 32),
		item(0x10, []byte("1.2.840.10008.3.1.1.1")))
	for _, pc := range pcs {
		body = append(body, pc...)
	}
	ui := cat(item(0x51, binary.BigEndian.AppendUint32(nil, 16384)), item(0x52, even(implUID)), item(0x55, []byte(implVer)))
	for _, e := range extra {
		ui = append(ui, e...)
	}
	return pdu(typ, append(body, item(0x50, ui)...))
}

func rqContext(id byte, abstract string, ts ...string) []byte {
	v := cat([]byte{id, 0, 0, 0}, item(0x30, even(abstract)))
	for _, t := range ts {
		v = append(v, item(0x40, even(t))...)
	}
	return item(0x20, v)
}

func acContext(id, result byte, ts string) []byte {
	return item(0x21, cat([]byte{id, 0, result, 0}, item(0x40, even(ts))))
}

// implicit VR LE element (command sets).
func iel(g, e uint16, v []byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, g)
	b = binary.LittleEndian.AppendUint16(b, e)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(v)))
	return append(b, v...)
}

func us(v uint16) []byte { return binary.LittleEndian.AppendUint16(nil, v) }

// explicit VR LE element with a 2-byte length.
func xel(g, e uint16, vr, v string) []byte {
	b := binary.LittleEndian.AppendUint16(nil, g)
	b = binary.LittleEndian.AppendUint16(b, e)
	b = append(b, vr...)
	val := even(v)
	if vr == "PN" || vr == "LO" || vr == "SH" || vr == "CS" {
		val = []byte(v)
		if len(val)%2 == 1 {
			val = append(val, ' ')
		}
	}
	b = binary.LittleEndian.AppendUint16(b, uint16(len(val)))
	return append(b, val...)
}

func pdv(id, mch byte, frag []byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(2+len(frag)))
	return append(append(b, id, mch), frag...)
}

func commandSet(elems ...[]byte) []byte {
	body := cat(elems...)
	return append(iel(0, 0, binary.LittleEndian.AppendUint32(nil, uint32(len(body)))), body...)
}

func storeRQ(msgID uint16) []byte {
	return commandSet(iel(0, 2, even(ctImage)), iel(0, 0x100, us(0x0001)), iel(0, 0x110, us(msgID)),
		iel(0, 0x700, us(0)), iel(0, 0x800, us(0)), iel(0, 0x1000, even("1.2.3.4.5")))
}

func ctDataset(manufacturer, model, serial string) []byte {
	return cat(
		xel(0x0008, 0x0016, "UI", ctImage),
		xel(0x0008, 0x0060, "CS", "CT"),
		xel(0x0008, 0x0070, "LO", manufacturer),
		xel(0x0008, 0x0080, "LO", "General Hospital"),
		xel(0x0008, 0x1010, "SH", "CTAWP12345"),
		xel(0x0008, 0x1090, "LO", model),
		xel(0x0010, 0x0010, "PN", "DOE^JOHN"),
		xel(0x0010, 0x0020, "LO", "MRN123"),
		xel(0x0018, 0x1000, "LO", serial),
		xel(0x0018, 0x1020, "LO", `revo_ct_22.0\SP1`),
	)
}

var (
	ctMAC   = net.HardwareAddr{0x00, 0x00, 0x48, 0x00, 0x00, 0x01}
	pacsMAC = net.HardwareAddr{0x00, 0x50, 0x56, 0x00, 0x00, 0x02}
)

func fromCT(t *testing.T, payload []byte) []byte {
	return testutil.Frame{SrcMAC: ctMAC, DstMAC: pacsMAC, SrcIP: net.ParseIP("10.40.0.10"), DstIP: net.ParseIP("10.40.0.200"),
		Proto: "tcp", SrcPort: 50001, DstPort: 104, TCPAck: true, Payload: payload}.Build(t)
}

func fromPACS(t *testing.T, payload []byte) []byte {
	return testutil.Frame{SrcMAC: pacsMAC, DstMAC: ctMAC, SrcIP: net.ParseIP("10.40.0.200"), DstIP: net.ParseIP("10.40.0.10"),
		Proto: "tcp", SrcPort: 104, DstPort: 50001, TCPAck: true, Payload: payload}.Build(t)
}

func parser(t *testing.T) *Parser {
	db, err := refdata.Default()
	if err != nil {
		t.Fatal(err)
	}
	return New(db)
}

func analyzer(t *testing.T, p *Parser, pii bool) *analysis.Analyzer {
	cfg := config.Default().Analysis
	cfg.PII = pii
	an, err := analysis.NewAnalyzer([]analysis.Parser{p}, cfg, analysis.Sinks{})
	if err != nil {
		t.Fatal(err)
	}
	return an
}

func roles(res *analysis.Result, mac string) []string {
	var out []string
	for _, h := range res.Hints {
		if h.Field == "role" && h.Subject.MAC == mac {
			out = append(out, h.Value)
		}
	}
	return out
}

// tcpConversation builds frames alternating CT→PACS, PACS→CT (starting
// with the CT) with consistent sequence numbers; nil entries are skipped.
func tcpConversation(t *testing.T, payloads ...[]byte) [][]byte {
	var out [][]byte
	seq := [2]uint32{1000, 5000}
	for i, p := range payloads {
		d := i % 2
		if p == nil {
			continue
		}
		f := testutil.Frame{SrcMAC: ctMAC, DstMAC: pacsMAC, SrcIP: net.ParseIP("10.40.0.10"), DstIP: net.ParseIP("10.40.0.200"),
			Proto: "tcp", SrcPort: 50001, DstPort: 104, TCPAck: true, Seq: seq[0], Ack: seq[1], Payload: p}
		if d == 1 {
			f.SrcMAC, f.DstMAC, f.SrcIP, f.DstIP, f.SrcPort, f.DstPort = pacsMAC, ctMAC, f.DstIP, f.SrcIP, 104, 50001
			f.Seq, f.Ack = seq[1], seq[0]
		}
		seq[d] += uint32(len(p))
		out = append(out, f.Build(t))
	}
	return out
}

// --- tests ---

func TestAssociation(t *testing.T) {
	an := analyzer(t, parser(t), false)
	identity := item(0x58, cat([]byte{2, 0}, binary.BigEndian.AppendUint16(nil, 4), []byte("tech"),
		binary.BigEndian.AppendUint16(nil, 6), []byte("s3cret")))
	rq := fromCT(t, assoc(1, "PACS", "CT01", [][]byte{
		rqContext(1, ctImage, explicit, "1.2.840.10008.1.2"),
		rqContext(3, verify, "1.2.840.10008.1.2"),
	}, geImplUID, "GE_CT_ADW", identity))
	res := an.Process(parsertest.Packet(t, rq))
	parsertest.WantHints(t, res, ctMAC.String(), "device_name=CT01", "vendor=GE Healthcare", "software_version=GE_CT_ADW",
		"role=dicom-scu:CT Image Storage", "role=dicom-scu:Verification")
	parsertest.WantHints(t, res, pacsMAC.String(), "device_name=PACS")
	d := res.Detail.(*Detail)
	parsertest.Equal(t, "info", res.Info, "A-ASSOCIATE-RQ CT01→PACS impl=GE Healthcare GE_CT_ADW 2 contexts")
	parsertest.Equal(t, "identity", d.UserIdentity, "username+passcode")
	if js, _ := json.Marshal(res); strings.Contains(string(js), "s3cret") || strings.Contains(string(js), "tech") {
		t.Fatalf("user identity content leaked: %s", js)
	}
	ts := parsertest.Tshark(t, rq, "dicom.assoc.ae.called", "dicom.assoc.ae.calling", "dicom.userinfo.uid", "dicom.userinfo.version", "dicom.pctx.abss.syntax")
	parsertest.Equal(t, "called", strings.TrimSpace(ts["dicom.assoc.ae.called"]), d.CalledAE)
	parsertest.Equal(t, "calling", strings.TrimSpace(ts["dicom.assoc.ae.calling"]), d.CallingAE)
	parsertest.Equal(t, "impl uid", ts["dicom.userinfo.uid"], d.ImplClassUID)
	parsertest.Equal(t, "impl version", ts["dicom.userinfo.version"], d.ImplVersion)
	if a := ts["dicom.pctx.abss.syntax"]; !strings.Contains(a, ctImage) || !strings.Contains(a, verify) {
		t.Errorf("tshark abstract syntaxes %q", a)
	}

	ac := fromPACS(t, assoc(2, "PACS", "CT01", [][]byte{acContext(1, 0, explicit), acContext(3, 3, "1.2.840.10008.1.2")}, dcmtkUID, "OFFIS_DCMTK_368"))
	res = an.Process(parsertest.Packet(t, ac))
	// DCMTK is a toolkit, not the PACS vendor.
	parsertest.WantHints(t, res, pacsMAC.String(), "device_name=PACS", "software=OFFIS DCMTK", "software_version=OFFIS_DCMTK_368")
	parsertest.NoHint(t, res, "vendor")
	if r := roles(res, pacsMAC.String()); !slices.Equal(r, []string{"dicom-scp:CT Image Storage"}) {
		t.Fatalf("scp roles %v", r)
	}
	parsertest.Equal(t, "info", res.Info, "A-ASSOCIATE-AC PACS→CT01 1/2 accepted impl=OFFIS DCMTK OFFIS_DCMTK_368")
	if fl := an.Flows().Snapshot(0); fl[0].Matched != 1 || fl[0].App != "dicom" {
		t.Fatalf("%+v", fl)
	}
}

func TestStoreWithDataset(t *testing.T) {
	p := parser(t)
	an := analyzer(t, p, false)
	an.Process(parsertest.Packet(t, fromCT(t, assoc(1, "PACS", "CT01", [][]byte{rqContext(1, ctImage, explicit)}, geImplUID, "GE"))))
	an.Process(parsertest.Packet(t, fromPACS(t, assoc(2, "PACS", "CT01", [][]byte{acContext(1, 0, explicit)}, dcmtkUID, "X"))))

	ds := ctDataset("GE MEDICAL SYSTEMS", "Revolution CT", "SN98765")
	store := fromCT(t, pdu(4, cat(pdv(1, 3, storeRQ(5)), pdv(1, 2, ds))))
	res := an.Process(parsertest.Packet(t, store))
	parsertest.WantHints(t, res, ctMAC.String(), "device_type=CT", "vendor=GE MEDICAL SYSTEMS", "model=Revolution CT",
		"serial=SN98765", "software_version=revo_ct_22.0, SP1", "device_name=CTAWP12345", "role=dicom-scu:CT Image Storage")
	d := res.Detail.(*Detail)
	parsertest.Equal(t, "info", res.Info, "P-DATA C-STORE-RQ msg=5 CT Image Storage CT GE MEDICAL SYSTEMS Revolution CT")
	parsertest.Equal(t, "institution", d.Equipment.Institution, "General Hospital")
	if js, _ := json.Marshal(res); strings.Contains(string(js), "DOE") || strings.Contains(string(js), "MRN123") {
		t.Fatalf("patient leaked without --pii: %s", js)
	}
	// tshark only decodes P-DATA within an association it has seen, with
	// consistent TCP sequence numbers.
	conv := tcpConversation(t,
		[]byte(nil), assoc(1, "PACS", "CT01", [][]byte{rqContext(1, ctImage, explicit)}, geImplUID, "GE"),
		assoc(2, "PACS", "CT01", [][]byte{acContext(1, 0, explicit)}, dcmtkUID, "X"), nil,
		pdu(4, cat(pdv(1, 3, storeRQ(5)), pdv(1, 2, ds))))
	path := filepath.Join(t.TempDir(), "c.pcap")
	testutil.WritePcap(t, path, conv...)
	// Dataset tags are text items in tshark's tree, not fields: compare
	// against the verbose decode.
	if _, err := exec.LookPath("tshark"); err == nil {
		out, err := exec.Command("tshark", "-n", "-V", "-r", path).CombinedOutput()
		if err != nil {
			t.Fatal(err)
		}
		e := d.Equipment
		for name, v := range map[string]string{"Modality": e.Modality, "Manufacturer": e.Manufacturer,
			"Manufacturer's Model Name": e.Model, "Device Serial Number": e.Serial, "Station Name": e.Station,
			"Institution Name": e.Institution, "Software Versions": strings.ReplaceAll(e.Software, ", ", `\`)} {
			if !regexp.MustCompile(regexp.QuoteMeta(name) + `\s+\[\w\w\] ` + regexp.QuoteMeta(v) + `\s*\n`).Match(out) {
				t.Errorf("tshark disagrees on %s=%q", name, v)
			}
		}
	}

	rsp := fromPACS(t, pdu(4, pdv(1, 3, commandSet(iel(0, 2, even(ctImage)), iel(0, 0x100, us(0x8001)), iel(0, 0x120, us(5)),
		iel(0, 0x800, us(0x0101)), iel(0, 0x900, us(0))))))
	res = an.Process(parsertest.Packet(t, rsp))
	parsertest.Equal(t, "rsp info", res.Info, "P-DATA C-STORE-RSP msg=5 Success CT Image Storage")
	parsertest.NoHint(t, res, "vendor") // the PACS's response carries no dataset
	fl := an.Flows().Snapshot(0)[0]
	if fl.Matched != 2 || fl.Summary["C-STORE-RQ"] != 1 || fl.Summary["Success"] != 1 {
		t.Fatalf("%+v", fl)
	}

	// Continuation: a mid-PDU segment carrying the dataset of the next image.
	res = an.Process(parsertest.Packet(t, fromCT(t, append(make([]byte, 100), ds...))))
	if res == nil || !res.Detail.(*Detail).Continuation {
		t.Fatalf("continuation %+v", res)
	}
	parsertest.WantHints(t, res, ctMAC.String(), "model=Revolution CT")
	// A headerless segment from the PACS side is not scanned.
	res = an.Process(parsertest.Packet(t, fromPACS(t, append(make([]byte, 100), ds...))))
	parsertest.NoHint(t, res, "model")
}

func TestPatientWithPII(t *testing.T) {
	an := analyzer(t, parser(t), true)
	an.Process(parsertest.Packet(t, fromCT(t, assoc(1, "PACS", "CT01", [][]byte{rqContext(1, ctImage, explicit)}, geImplUID, "GE"))))
	res := an.Process(parsertest.Packet(t, fromCT(t, pdu(4, cat(pdv(1, 3, storeRQ(1)), pdv(1, 2, ctDataset("GE", "X", "1")))))))
	parsertest.Equal(t, "patient", res.Detail.(*Detail).Patient, "MRN123 DOE^JOHN")
}

func TestForwarderDetection(t *testing.T) {
	p := parser(t)
	an := analyzer(t, p, false)
	an.Process(parsertest.Packet(t, fromCT(t, assoc(1, "WS", "PACS", [][]byte{rqContext(1, ctImage, explicit)}, dcmtkUID, "X"))))
	first := an.Process(parsertest.Packet(t, fromCT(t, pdu(4, cat(pdv(1, 3, storeRQ(1)), pdv(1, 2, ctDataset("GE MEDICAL SYSTEMS", "Revolution CT", "A")))))))
	parsertest.WantHints(t, first, "", "model=Revolution CT")
	second := an.Process(parsertest.Packet(t, fromCT(t, pdu(4, cat(pdv(1, 3, storeRQ(2)), pdv(1, 2, ctDataset("SIEMENS", "SOMATOM Force", "B")))))))
	parsertest.WantHints(t, second, ctMAC.String(), "role=dicom-forwarder")
	parsertest.NoHint(t, second, "model")
}

func TestImplicitVRDataset(t *testing.T) {
	impl := cat(iel(0x0008, 0x0060, []byte("MR")), iel(0x0008, 0x0070, []byte("SIEMENS ")), iel(0x0008, 0x1090, []byte("MAGNETOM Vida")))
	an := analyzer(t, parser(t), false)
	an.Process(parsertest.Packet(t, fromCT(t, assoc(1, "PACS", "MR01", [][]byte{rqContext(1, ctImage, "1.2.840.10008.1.2")}, geImplUID, "X"))))
	an.Process(parsertest.Packet(t, fromPACS(t, assoc(2, "PACS", "MR01", [][]byte{acContext(1, 0, "1.2.840.10008.1.2")}, dcmtkUID, "X"))))
	res := an.Process(parsertest.Packet(t, fromCT(t, pdu(4, cat(pdv(1, 3, storeRQ(1)), pdv(1, 2, impl))))))
	parsertest.WantHints(t, res, "", "device_type=MR", "vendor=SIEMENS", "model=MAGNETOM Vida")
}

func TestFindPendingNotATransaction(t *testing.T) {
	findRsp := func(st uint16) []byte {
		return fromPACS(t, pdu(4, pdv(1, 3, commandSet(iel(0, 0x100, us(0x8020)), iel(0, 0x120, us(9)), iel(0, 0x900, us(st))))))
	}
	res := parsertest.Parse(t, parser(t), findRsp(0xff00))
	if res.Txn != nil {
		t.Fatalf("pending response must not complete the transaction: %+v", res.Txn)
	}
	if res = parsertest.Parse(t, parser(t), findRsp(0)); res.Txn == nil || res.Txn.Outcome != "Success" || res.Txn.Key != "msg:9" {
		t.Fatalf("%+v", res.Txn)
	}
}

func TestReleaseAbortAndGarbage(t *testing.T) {
	res, err := New(nil).Parse(parsertest.Packet(t, fromCT(t, pdu(5, make([]byte, 4)))))
	if err != nil || res.Info != "A-RELEASE-RQ" || res.Txn == nil || res.Txn.Key != "release" {
		t.Fatalf("%v %+v", err, res)
	}
	res, err = New(nil).Parse(parsertest.Packet(t, fromCT(t, pdu(7, []byte{0, 0, 2, 6}))))
	if err != nil || res.Info != "A-ABORT source=2 reason=6" {
		t.Fatalf("%v %+v", err, res)
	}
	for _, b := range [][]byte{[]byte("GET / HTTP/1.1\r\n\r\n"), pdu(1, make([]byte, 10)), pdu(5, make([]byte, 8)), {8, 0, 0, 0, 0, 4, 0, 0, 0, 0}} {
		pk := parsertest.Packet(t, fromCT(t, b))
		if New(nil).Sniff(pk) >= 50 {
			t.Errorf("%x sniffed", b)
		}
		if _, err := New(nil).Parse(pk); err == nil {
			t.Errorf("%x parsed", b)
		}
	}
}
