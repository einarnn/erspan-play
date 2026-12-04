package modbus

import (
	"encoding/binary"
	"net"
	"path/filepath"
	"testing"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/analysis/parsertest"
	"erspan-generator/internal/config"
	"erspan-generator/internal/testutil"
)

var (
	scadaMAC = net.HardwareAddr{0x00, 0x50, 0x56, 0x00, 0x00, 0x01}
	plcMAC   = net.HardwareAddr{0x00, 0x80, 0xf4, 0x00, 0x00, 0x02} // Schneider OUI
)

func adu(tid uint16, unit byte, pdu ...byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, tid)
	b = append(b, 0, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(1+len(pdu)))
	return append(append(b, unit), pdu...)
}

func req(t *testing.T, payload []byte) []byte {
	return testutil.Frame{SrcMAC: scadaMAC, DstMAC: plcMAC, SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.20"),
		Proto: "tcp", SrcPort: 50000, DstPort: 502, TCPAck: true, Payload: payload}.Build(t)
}

func rsp(t *testing.T, payload []byte) []byte {
	return testutil.Frame{SrcMAC: plcMAC, DstMAC: scadaMAC, SrcIP: net.ParseIP("10.0.0.20"), DstIP: net.ParseIP("10.0.0.1"),
		Proto: "tcp", SrcPort: 502, DstPort: 50000, TCPAck: true, Payload: payload}.Build(t)
}

func obj(id byte, v string) []byte { return append([]byte{id, byte(len(v))}, v...) }

func devIDResponse(tid uint16, unit byte) []byte {
	pdu := []byte{43, 14, 1, 0x81, 0, 0, 5}
	for _, o := range [][]byte{obj(0, "Schneider Electric"), obj(1, "BMX P34 2020"), obj(2, "v2.70"),
		obj(4, "Modicon M340"), obj(6, "PUMPSTATION_7")} {
		pdu = append(pdu, o...)
	}
	return adu(tid, unit, pdu...)
}

func analyzer(t *testing.T, values bool) *analysis.Analyzer {
	cfg := config.Default().Analysis
	cfg.Values = values
	an, err := analysis.NewAnalyzer([]analysis.Parser{New()}, cfg, analysis.Sinks{})
	if err != nil {
		t.Fatal(err)
	}
	return an
}

func subject(res *analysis.Result, field string) analysis.AssetRef {
	for _, h := range res.Hints {
		if h.Field == field {
			return h.Subject
		}
	}
	return analysis.AssetRef{}
}

func TestReadDeviceIdentification(t *testing.T) {
	an := analyzer(t, false)
	q := req(t, adu(1, 1, 43, 14, 1, 0))
	res := an.Process(parsertest.Packet(t, q))
	if res == nil || res.Info != "request fc=43 Encapsulated Interface Transport unit=1 Read Device ID code=1 object=0" {
		t.Fatalf("%+v", res)
	}
	parsertest.WantHints(t, res, scadaMAC.String(), "role=modbus-client")
	r := rsp(t, devIDResponse(1, 1))
	res = an.Process(parsertest.Packet(t, r))
	parsertest.WantHints(t, res, plcMAC.String(), "vendor=Schneider Electric", "model=BMX P34 2020", "firmware_version=v2.70",
		"model=Modicon M340", "device_name=PUMPSTATION_7", "role=modbus-server")
	if s := subject(res, "vendor"); s.Sub != "modbus:1" || s.IP != "10.0.0.20" {
		t.Fatalf("unit 1 should be a sub-device: %+v", s)
	}
	if s := subject(res, "role"); s.Sub != "" {
		t.Fatalf("the TCP endpoint is the server: %+v", s)
	}
	if fl := an.Flows().Snapshot(0); len(fl) != 1 || fl[0].Matched != 1 || fl[0].Summary["fc=43"] != 1 || fl[0].Summary["OK"] != 1 {
		t.Fatalf("flow %+v", fl)
	}
	path := filepath.Join(t.TempDir(), "m.pcap")
	testutil.WritePcap(t, path, q, r)
	rows := testutil.Tshark(t, path, "mbtcp.trans_id", "mbtcp.unit_id", "modbus.func_code", "modbus.mei", "modbus.object_str_value")
	parsertest.Equal(t, "tshark", rows[1], []string{"1", "1", "43", "14", "Schneider Electric,BMX P34 2020,v2.70,Modicon M340,PUMPSTATION_7"})
	parsertest.Equal(t, "device id", res.Detail.(*Detail).DeviceID["ProductName"], "Modicon M340")

	// Unit 255 addresses the TCP device itself.
	res, err := New().Parse(parsertest.Packet(t, rsp(t, devIDResponse(2, 255))))
	if err != nil {
		t.Fatal(err)
	}
	if s := subject(res, "vendor"); s.Sub != "" || s.MAC != plcMAC.String() {
		t.Fatalf("unit 255: %+v", s)
	}
}

func TestRegisterValuesOnlyWithFlag(t *testing.T) {
	for _, values := range []bool{false, true} {
		an := analyzer(t, values)
		q := req(t, adu(7, 1, 3, 0x00, 0x64, 0x00, 0x02)) // read 2 holding registers at 100
		res := an.Process(parsertest.Packet(t, q))
		if d := res.Detail.(*Detail); *d.Address != 100 || d.Quantity != 2 || res.Tags[0] != "fc=3" {
			t.Fatalf("%+v", d)
		}
		r := rsp(t, adu(7, 1, 3, 4, 0x04, 0xd2, 0x00, 0x2a))
		res = an.Process(parsertest.Packet(t, r))
		d := res.Detail.(*Detail)
		if !values {
			if len(d.Values) != 0 {
				t.Fatalf("values without --values: %v", d.Values)
			}
			continue
		}
		parsertest.Equal(t, "values", d.Values, []string{"hr[100]=1234", "hr[101]=42"})
		path := filepath.Join(t.TempDir(), "m.pcap")
		testutil.WritePcap(t, path, q, r)
		rows := testutil.Tshark(t, path, "modbus.reference_num", "modbus.word_cnt", "modbus.regval_uint16")
		parsertest.Equal(t, "tshark req", rows[0][:2], []string{"100", "2"})
		parsertest.Equal(t, "tshark rsp", rows[1][2], "1234,42")
	}
}

func TestGatewayException(t *testing.T) {
	r := rsp(t, adu(9, 17, 0x83, 11))
	res := parsertest.Parse(t, New(), r)
	parsertest.WantHints(t, res, plcMAC.String(), "role=modbus-gateway")
	if res.Txn == nil || res.Txn.Outcome != "exception 11" || res.Detail.(*Detail).Exception != "Gateway Target Device Failed to Respond" {
		t.Fatalf("%+v %+v", res.Txn, res.Detail)
	}
	ts := parsertest.Tshark(t, r, "modbus.exception_code")
	parsertest.Equal(t, "exception", ts["modbus.exception_code"], "11")
}

func TestReportServerIDAndPipelining(t *testing.T) {
	sid := append([]byte{17, 0}, append([]byte{0x01, 0xff}, "PM5560 Power Meter\x00\x01\x02"...)...)
	sid[1] = byte(len(sid) - 2)
	res := parsertest.Parse(t, New(), rsp(t, adu(3, 255, sid...)))
	parsertest.WantHints(t, res, plcMAC.String(), "fingerprint=modbus-sid:PM5560 Power Meter")

	two := append(adu(1, 1, 3, 0, 0, 0, 1), adu(2, 1, 3, 0, 1, 0, 1)...)
	res = parsertest.Parse(t, New(), req(t, two))
	if d := res.Detail.(*Detail); d.MoreADUs != 1 || d.TransactionID != 1 {
		t.Fatalf("%+v", d)
	}
}

func TestGarbageRejected(t *testing.T) {
	for _, b := range [][]byte{
		[]byte("GET / HTTP/1.1\r\nHost: plc\r\n\r\n"),
		append(adu(1, 1, 3, 0, 0, 0, 1)[:2], 0, 1, 0, 6, 1, 3, 0, 0, 0, 1), // protocol ID 1
		adu(1, 1, 3, 0, 0, 0, 1)[:10],                                      // length says more, not truncated
		adu(1, 1, 99, 0),                                                   // unknown function
	} {
		pk := parsertest.Packet(t, req(t, b))
		if New().Sniff(pk) != 0 {
			t.Errorf("%x sniffed", b)
		}
		if _, err := New().Parse(pk); err == nil {
			t.Errorf("%x parsed", b)
		}
	}
	// Truncated by ERSPAN: still decodes what is there.
	pk := parsertest.Packet(t, rsp(t, devIDResponse(1, 1)))
	pk.Payload, pk.Truncated = pk.Payload[:40], true
	res, err := New().Parse(pk)
	if err != nil {
		t.Fatal(err)
	}
	parsertest.WantHints(t, res, "", "vendor=Schneider Electric")
}
