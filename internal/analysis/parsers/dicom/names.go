package dicom

import "fmt"

// sopClasses names common SOP classes (PS3.4 / PS3.6 Annex A). Unknown
// UIDs are shown as-is.
var sopClasses = map[string]string{
	"1.2.840.10008.1.1":                "Verification",
	"1.2.840.10008.1.20.1":             "Storage Commitment Push Model",
	"1.2.840.10008.3.1.2.3.3":          "Modality Performed Procedure Step",
	"1.2.840.10008.5.1.4.31":           "Modality Worklist Information Model - FIND",
	"1.2.840.10008.5.1.4.1.2.1.1":      "Patient Root Query/Retrieve - FIND",
	"1.2.840.10008.5.1.4.1.2.1.2":      "Patient Root Query/Retrieve - MOVE",
	"1.2.840.10008.5.1.4.1.2.1.3":      "Patient Root Query/Retrieve - GET",
	"1.2.840.10008.5.1.4.1.2.2.1":      "Study Root Query/Retrieve - FIND",
	"1.2.840.10008.5.1.4.1.2.2.2":      "Study Root Query/Retrieve - MOVE",
	"1.2.840.10008.5.1.4.1.2.2.3":      "Study Root Query/Retrieve - GET",
	"1.2.840.10008.5.1.1.9":            "Basic Grayscale Print Management Meta",
	"1.2.840.10008.5.1.1.18":           "Basic Color Print Management Meta",
	"1.2.840.10008.5.1.4.1.1.1":        "CR Image Storage",
	"1.2.840.10008.5.1.4.1.1.1.1":      "Digital X-Ray Image Storage - For Presentation",
	"1.2.840.10008.5.1.4.1.1.1.1.1":    "Digital X-Ray Image Storage - For Processing",
	"1.2.840.10008.5.1.4.1.1.1.2":      "Digital Mammography X-Ray Image Storage - For Presentation",
	"1.2.840.10008.5.1.4.1.1.1.2.1":    "Digital Mammography X-Ray Image Storage - For Processing",
	"1.2.840.10008.5.1.4.1.1.2":        "CT Image Storage",
	"1.2.840.10008.5.1.4.1.1.2.1":      "Enhanced CT Image Storage",
	"1.2.840.10008.5.1.4.1.1.3.1":      "Ultrasound Multi-frame Image Storage",
	"1.2.840.10008.5.1.4.1.1.4":        "MR Image Storage",
	"1.2.840.10008.5.1.4.1.1.4.1":      "Enhanced MR Image Storage",
	"1.2.840.10008.5.1.4.1.1.6.1":      "Ultrasound Image Storage",
	"1.2.840.10008.5.1.4.1.1.7":        "Secondary Capture Image Storage",
	"1.2.840.10008.5.1.4.1.1.11.1":     "Grayscale Softcopy Presentation State Storage",
	"1.2.840.10008.5.1.4.1.1.12.1":     "X-Ray Angiographic Image Storage",
	"1.2.840.10008.5.1.4.1.1.12.2":     "X-Ray Radiofluoroscopic Image Storage",
	"1.2.840.10008.5.1.4.1.1.13.1.3":   "Breast Tomosynthesis Image Storage",
	"1.2.840.10008.5.1.4.1.1.20":       "Nuclear Medicine Image Storage",
	"1.2.840.10008.5.1.4.1.1.77.1.4":   "VL Photographic Image Storage",
	"1.2.840.10008.5.1.4.1.1.77.1.5.1": "Ophthalmic Photography 8 Bit Image Storage",
	"1.2.840.10008.5.1.4.1.1.88.11":    "Basic Text SR Storage",
	"1.2.840.10008.5.1.4.1.1.88.22":    "Enhanced SR Storage",
	"1.2.840.10008.5.1.4.1.1.88.33":    "Comprehensive SR Storage",
	"1.2.840.10008.5.1.4.1.1.88.59":    "Key Object Selection Document Storage",
	"1.2.840.10008.5.1.4.1.1.104.1":    "Encapsulated PDF Storage",
	"1.2.840.10008.5.1.4.1.1.128":      "Positron Emission Tomography Image Storage",
	"1.2.840.10008.5.1.4.1.1.481.1":    "RT Image Storage",
	"1.2.840.10008.5.1.4.1.1.481.2":    "RT Dose Storage",
	"1.2.840.10008.5.1.4.1.1.481.3":    "RT Structure Set Storage",
	"1.2.840.10008.5.1.4.1.1.481.5":    "RT Plan Storage",
}

func sopName(uid string) string {
	if n, ok := sopClasses[uid]; ok {
		return n
	}
	return uid
}

const (
	tsImplicitLE = "1.2.840.10008.1.2"
	tsExplicitBE = "1.2.840.10008.1.2.2"
	tsDeflated   = "1.2.840.10008.1.2.1.99"
)

var transferSyntaxes = map[string]string{
	tsImplicitLE:              "Implicit VR Little Endian",
	"1.2.840.10008.1.2.1":     "Explicit VR Little Endian",
	tsDeflated:                "Deflated Explicit VR Little Endian",
	tsExplicitBE:              "Explicit VR Big Endian",
	"1.2.840.10008.1.2.4.50":  "JPEG Baseline",
	"1.2.840.10008.1.2.4.51":  "JPEG Extended",
	"1.2.840.10008.1.2.4.57":  "JPEG Lossless",
	"1.2.840.10008.1.2.4.70":  "JPEG Lossless SV1",
	"1.2.840.10008.1.2.4.80":  "JPEG-LS Lossless",
	"1.2.840.10008.1.2.4.81":  "JPEG-LS Near-Lossless",
	"1.2.840.10008.1.2.4.90":  "JPEG 2000 Lossless",
	"1.2.840.10008.1.2.4.91":  "JPEG 2000",
	"1.2.840.10008.1.2.4.201": "HTJ2K Lossless",
	"1.2.840.10008.1.2.4.203": "HTJ2K",
	"1.2.840.10008.1.2.5":     "RLE Lossless",
}

func tsName(uid string) string {
	if n, ok := transferSyntaxes[uid]; ok {
		return n
	}
	return uid
}

var pduTypes = []string{"", "A-ASSOCIATE-RQ", "A-ASSOCIATE-AC", "A-ASSOCIATE-RJ", "P-DATA-TF", "A-RELEASE-RQ", "A-RELEASE-RP", "A-ABORT"}

var commands = map[uint16]string{
	0x0001: "C-STORE-RQ", 0x8001: "C-STORE-RSP", 0x0010: "C-GET-RQ", 0x8010: "C-GET-RSP",
	0x0020: "C-FIND-RQ", 0x8020: "C-FIND-RSP", 0x0021: "C-MOVE-RQ", 0x8021: "C-MOVE-RSP",
	0x0030: "C-ECHO-RQ", 0x8030: "C-ECHO-RSP", 0x0FFF: "C-CANCEL-RQ",
	0x0100: "N-EVENT-REPORT-RQ", 0x8100: "N-EVENT-REPORT-RSP", 0x0110: "N-GET-RQ", 0x8110: "N-GET-RSP",
	0x0120: "N-SET-RQ", 0x8120: "N-SET-RSP", 0x0130: "N-ACTION-RQ", 0x8130: "N-ACTION-RSP",
	0x0140: "N-CREATE-RQ", 0x8140: "N-CREATE-RSP", 0x0150: "N-DELETE-RQ", 0x8150: "N-DELETE-RSP",
}

func commandName(c uint16) string {
	if n, ok := commands[c]; ok {
		return n
	}
	return fmt.Sprintf("command-%#04x", c)
}

// status classifies a DIMSE status (PS3.7 Annex C).
func status(s uint16) (name string, pending bool) {
	switch {
	case s == 0x0000:
		return "Success", false
	case s == 0xFF00 || s == 0xFF01:
		return "Pending", true
	case s == 0xFE00:
		return "Cancel", false
	case s == 0x0001 || s&0xF000 == 0xB000 || s == 0x0107 || s == 0x0116:
		return fmt.Sprintf("Warning %#04x", s), false
	}
	return fmt.Sprintf("Failure %#04x", s), false
}

var pcResults = []string{"acceptance", "user-rejection", "no-reason", "abstract-syntax-not-supported", "transfer-syntaxes-not-supported"}

var identityTypes = map[byte]string{1: "username", 2: "username+passcode", 3: "kerberos", 4: "saml", 5: "jwt"}
