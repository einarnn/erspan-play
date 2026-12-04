package hl7

import (
	"encoding/json"
	"net"
	"strings"
	"testing"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/analysis/parsertest"
	"erspan-generator/internal/config"
	"erspan-generator/internal/testutil"
)

var (
	gwMAC  = net.HardwareAddr{0x00, 0x09, 0xfb, 0x00, 0x00, 0x01} // monitor gateway
	ehrMAC = net.HardwareAddr{0x00, 0x50, 0x56, 0x00, 0x00, 0x02}
)

func mllp(segs ...string) []byte {
	return []byte("\x0b" + strings.Join(segs, "\r") + "\r\x1c\r")
}

func toEHR(t *testing.T, payload []byte) []byte {
	return testutil.Frame{SrcMAC: gwMAC, DstMAC: ehrMAC, SrcIP: net.ParseIP("10.20.0.5"), DstIP: net.ParseIP("10.30.0.9"),
		Proto: "tcp", SrcPort: 50123, DstPort: 2575, TCPAck: true, Payload: payload}.Build(t)
}

func fromEHR(t *testing.T, payload []byte) []byte {
	return testutil.Frame{SrcMAC: ehrMAC, DstMAC: gwMAC, SrcIP: net.ParseIP("10.30.0.9"), DstIP: net.ParseIP("10.20.0.5"),
		Proto: "tcp", SrcPort: 2575, DstPort: 50123, TCPAck: true, Payload: payload}.Build(t)
}

var oru = []string{
	`MSH|^~\&|IntelliVue^1.2.840.113704.1^ISO|ICU|EPIC|GENHOSP|20260101120000||ORU^R01^ORU_R01|MSG0001|P|2.6|||AL|NE||UNICODE UTF-8`,
	`SFT|Philips Medical Systems|M.00.03|IntelliVue Information Center|IIC-BIN-42`,
	`PID|1||123456^^^MRN||Doe^John`,
	`OBR|1|||69837-1^Vital signs^LN`,
	`OBX|1|NM|8867-4^Heart rate^LN||72|/min|||||F|||||||MX800-SN12345^Philips^1.3.6.1.4.1.57^ISO`,
	`OBX|2|NM|8310-5^Body temperature^LN||36.8|Cel|||||F|||||||MX800-SN12345^Philips^1.3.6.1.4.1.57^ISO`,
	`EQU|PM-ICU-07^GENHOSP`,
}

func TestORUAndAck(t *testing.T) {
	an, err := analysis.NewAnalyzer([]analysis.Parser{New()}, config.Default().Analysis, analysis.Sinks{})
	if err != nil {
		t.Fatal(err)
	}
	f := toEHR(t, mllp(oru...))
	res := an.Process(parsertest.Packet(t, f))
	if res == nil {
		t.Fatal("not parsed")
	}
	parsertest.WantHints(t, res, gwMAC.String(), "software=IntelliVue", "device_name=ICU", "vendor=Philips Medical Systems",
		"software_version=M.00.03", "software=IntelliVue Information Center", "device_name=MX800-SN12345",
		"device_name=PM-ICU-07", "role=hl7-sender")
	parsertest.WantHints(t, res, ehrMAC.String(), "software=EPIC", "role=hl7-receiver")
	d := res.Detail.(*Detail)
	parsertest.Equal(t, "info", res.Info, "ORU^R01 id=MSG0001 IntelliVue^1.2.840.113704.1^ISO→EPIC v2.6")
	parsertest.Equal(t, "equipment", d.Equipment, []string{"MX800-SN12345^Philips^1.3.6.1.4.1.57^ISO", "PM-ICU-07^GENHOSP"})
	parsertest.Equal(t, "segments", d.Segments, []string{"MSH", "SFT", "PID", "OBR", "OBX", "OBX", "EQU"})
	if !d.Complete || res.Partial || res.Txn == nil || !res.Txn.Request || res.Txn.Key != "MSG0001" || res.Tags[0] != "ORU^R01" {
		t.Fatalf("%+v %+v %v", d, res.Txn, res.Tags)
	}
	js, _ := json.Marshal(res)
	for _, phi := range []string{"Doe", "123456", "72", "36.8"} {
		if strings.Contains(string(js)+res.Info, phi) {
			t.Fatalf("%q leaked without --pii: %s", phi, js)
		}
	}
	ts := parsertest.Tshark(t, f, "hl7.message.type", "hl7.event.type")
	parsertest.Equal(t, "tshark", []string{ts["hl7.message.type"], ts["hl7.event.type"]}, []string{"ORU", "R01"})

	ack := an.Process(parsertest.Packet(t, fromEHR(t, mllp(`MSH|^~\&|EPIC|GENHOSP|IntelliVue|ICU|20260101120001||ACK^R01|ACK0001|P|2.6`, `MSA|AA|MSG0001`))))
	if ack == nil || ack.Txn == nil || ack.Txn.Outcome != "AA" || ack.Txn.Key != "MSG0001" || ack.Info != "ACK^R01 id=ACK0001 EPIC→IntelliVue v2.6 ack=AA" {
		t.Fatalf("%+v", ack)
	}
	if fl := an.Flows().Snapshot(0); len(fl) != 1 || fl[0].Matched != 1 || fl[0].Summary["AA"] != 1 || fl[0].Summary["ORU^R01"] != 1 {
		t.Fatalf("%+v", fl)
	}
}

func TestPatientOnlyWithPII(t *testing.T) {
	pk := parsertest.Packet(t, toEHR(t, mllp(oru...)))
	pk.Opts.PII = true
	res, err := New().Parse(pk)
	if err != nil {
		t.Fatal(err)
	}
	parsertest.Equal(t, "patient", res.Detail.(*Detail).Patient, "123456 Doe^John")
	parsertest.NoHint(t, res, "user") // patients are not asset identity
}

func TestContinuationSegment(t *testing.T) {
	an, _ := analysis.NewAnalyzer([]analysis.Parser{New()}, config.Default().Analysis, analysis.Sinks{})
	msg := mllp(oru...)
	cut := strings.Index(string(msg), "OBX|2") + 10 // mid-line
	first := an.Process(parsertest.Packet(t, toEHR(t, msg[:cut])))
	if first == nil || !first.Partial || first.Detail.(*Detail).Complete {
		t.Fatalf("first %+v", first)
	}
	// The cut OBX|2 line is dropped from the first segment...
	parsertest.Equal(t, "first segments", first.Detail.(*Detail).Segments, []string{"MSH", "SFT", "PID", "OBR", "OBX"})
	second := an.Process(parsertest.Packet(t, toEHR(t, msg[cut:])))
	if second == nil || second.Detail.(*Detail).Framing != "continuation" || !second.Detail.(*Detail).Complete || second.Txn != nil {
		t.Fatalf("second %+v", second)
	}
	// ...and its tail is skipped in the second; EQU is still found.
	parsertest.WantHints(t, second, gwMAC.String(), "device_name=PM-ICU-07")
	parsertest.Equal(t, "second segments", second.Detail.(*Detail).Segments, []string{"EQU"})
	// Without a message in progress, a headerless segment is not HL7.
	if _, err := New().Parse(parsertest.Packet(t, toEHR(t, msg[cut:]))); err == nil {
		t.Fatal("headerless segment without flow context should fail")
	}
}

func TestEscapesCharsetAndBareFraming(t *testing.T) {
	raw := []byte("MSH|^~\\&|Lab\\T\\Path\\F\\X|St. Jos\xe9|LIS|H|||ADT^A01|C1|P|2.3.1||||||8859/1\r")
	res := parsertest.Parse(t, New(), toEHR(t, raw))
	parsertest.WantHints(t, res, "", "software=Lab&Path|X", "device_name=St. José")
	if d := res.Detail.(*Detail); d.Framing != "bare" || res.Partial {
		t.Fatalf("%+v", d)
	}
	// Non-default delimiters are honoured.
	res = parsertest.Parse(t, New(), toEHR(t, mllp(`MSH#*~\&#Analyzer*X#LAB#LIS#H###OUL*R22#C2#P#2.5.1`)))
	parsertest.WantHints(t, res, "", "software=Analyzer")
	parsertest.Equal(t, "type", res.Detail.(*Detail).MessageType, "OUL^R22")
}

func TestGarbageRejected(t *testing.T) {
	for _, b := range []string{"GET / HTTP/1.1\r\n\r\n", "\x0bMSHX^~\\&|", "MSH|", "\x0bPID|1||x\r\x1c\r"} {
		pk := parsertest.Packet(t, toEHR(t, []byte(b)))
		if New().Sniff(pk) != 0 {
			t.Errorf("%q sniffed", b)
		}
		if _, err := New().Parse(pk); err == nil {
			t.Errorf("%q parsed", b)
		}
	}
}
