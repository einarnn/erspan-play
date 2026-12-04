package bacnet

import "fmt"

const objDevice = 8

var objectTypes = []string{
	"analog-input", "analog-output", "analog-value", "binary-input", "binary-output", "binary-value",
	"calendar", "command", "device", "event-enrollment", "file", "group", "loop", "multi-state-input",
	"multi-state-output", "notification-class", "program", "schedule", "averaging", "multi-state-value",
	"trend-log",
}

func objectName(typ int, inst uint32) string {
	if typ < len(objectTypes) {
		return fmt.Sprintf("%s:%d", objectTypes[typ], inst)
	}
	return fmt.Sprintf("type-%d:%d", typ, inst)
}

// Device-object properties of interest (ASHRAE 135 BACnetPropertyIdentifier).
const (
	propAppSoftwareVersion = 12
	propDescription        = 28
	propFirmwareRevision   = 44
	propLocation           = 58
	propModelName          = 70
	propObjectName         = 77
	propPresentValue       = 85
	propProtocolRevision   = 139
	propVendorIdentifier   = 120
	propVendorName         = 121
	propSerialNumber       = 372
)

var propNames = map[uint64]string{
	propAppSoftwareVersion: "application-software-version", propDescription: "description",
	propFirmwareRevision: "firmware-revision", propLocation: "location", propModelName: "model-name",
	propObjectName: "object-name", propPresentValue: "present-value", propProtocolRevision: "protocol-revision",
	propVendorIdentifier: "vendor-identifier", propVendorName: "vendor-name", propSerialNumber: "serial-number",
	75: "object-identifier", 76: "object-list", 79: "object-type", 98: "protocol-version", 112: "system-status",
	117: "units", 8: "all", 80: "optional", 105: "required",
}

func propName(p uint64) string {
	if n, ok := propNames[p]; ok {
		return n
	}
	return fmt.Sprintf("prop-%d", p)
}

// identity maps device-object properties to hint fields.
var identity = map[uint64]string{
	propVendorName: "vendor", propModelName: "model", propFirmwareRevision: "firmware_version",
	propAppSoftwareVersion: "software_version", propObjectName: "device_name", propLocation: "location",
	propSerialNumber: "serial",
}

var bvlcFunctions = []string{
	"BVLC-Result", "Write-BDT", "Read-BDT", "Read-BDT-Ack", "Forwarded-NPDU", "Register-Foreign-Device",
	"Read-FDT", "Read-FDT-Ack", "Delete-FDT-Entry", "Distribute-Broadcast-To-Network",
	"Original-Unicast-NPDU", "Original-Broadcast-NPDU", "Secure-BVLL",
}

var netMessages = map[byte]string{
	0x00: "Who-Is-Router-To-Network", 0x01: "I-Am-Router-To-Network", 0x02: "I-Could-Be-Router-To-Network",
	0x03: "Reject-Message-To-Network", 0x04: "Router-Busy-To-Network", 0x05: "Router-Available-To-Network",
	0x06: "Initialize-Routing-Table", 0x07: "Initialize-Routing-Table-Ack", 0x08: "Establish-Connection-To-Network",
	0x09: "Disconnect-Connection-To-Network", 0x12: "What-Is-Network-Number", 0x13: "Network-Number-Is",
}

var pduTypes = []string{"Confirmed-Request", "Unconfirmed-Request", "SimpleACK", "ComplexACK", "SegmentACK", "Error", "Reject", "Abort"}

var confirmed = []string{
	"AcknowledgeAlarm", "ConfirmedCOVNotification", "ConfirmedEventNotification", "GetAlarmSummary",
	"GetEnrollmentSummary", "SubscribeCOV", "AtomicReadFile", "AtomicWriteFile", "AddListElement",
	"RemoveListElement", "CreateObject", "DeleteObject", "ReadProperty", "ReadPropertyConditional",
	"ReadPropertyMultiple", "WriteProperty", "WritePropertyMultiple", "DeviceCommunicationControl",
	"ConfirmedPrivateTransfer", "ConfirmedTextMessage", "ReinitializeDevice", "VT-Open", "VT-Close", "VT-Data",
	"Authenticate", "RequestKey", "ReadRange", "LifeSafetyOperation", "SubscribeCOVProperty",
	"GetEventInformation", "SubscribeCOVPropertyMultiple", "ConfirmedCOVNotificationMultiple",
}

var unconfirmed = []string{
	"I-Am", "I-Have", "UnconfirmedCOVNotification", "UnconfirmedEventNotification", "UnconfirmedPrivateTransfer",
	"UnconfirmedTextMessage", "TimeSynchronization", "Who-Has", "Who-Is", "UTCTimeSynchronization", "WriteGroup",
	"UnconfirmedCOVNotificationMultiple",
}

const (
	svcReadProperty         = 12
	svcReadPropertyMultiple = 14
	svcWriteProperty        = 15
	svcIAm                  = 0
	svcIHave                = 1
)

func name(list []string, i int, kind string) string {
	if i >= 0 && i < len(list) {
		return list[i]
	}
	return fmt.Sprintf("%s-%d", kind, i)
}

var segmentation = []string{"both", "transmit", "receive", "none"}

var errorClasses = []string{"device", "object", "property", "resources", "security", "services", "vt", "communication"}

var errorCodes = map[uint64]string{31: "unknown-object", 32: "unknown-property"}
