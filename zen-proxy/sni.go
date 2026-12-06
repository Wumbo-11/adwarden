package proxy

import "encoding/binary"

// extractSNI parses a raw TLS ClientHello record (5-byte record header + handshake
// payload) and returns the RFC 6066 Server Name Indication (SNI) hostname, or ""
// if the record is not a valid TLS ClientHello or has no SNI extension.
func extractSNI(rec []byte) string {
	// TLS record header: type(1)=22, version(2), length(2)
	if len(rec) < 5+4 || rec[0] != recordTypeHandshake {
		return ""
	}
	p := rec[5:]
	// Handshake header: msg_type(1)=1 (ClientHello), length(3)
	if p[0] != 1 {
		return ""
	}
	hsLen := int(p[1])<<16 | int(p[2])<<8 | int(p[3])
	if len(p) < 4+hsLen {
		p = p[4:]
	} else {
		p = p[4 : 4+hsLen]
	}
	// client_version(2) + random(32)
	if len(p) < 34 {
		return ""
	}
	p = p[34:]
	// session_id
	if len(p) < 1 {
		return ""
	}
	sidLen := int(p[0])
	if len(p) < 1+sidLen {
		return ""
	}
	p = p[1+sidLen:]
	// cipher_suites
	if len(p) < 2 {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(p[:2]))
	if len(p) < 2+csLen {
		return ""
	}
	p = p[2+csLen:]
	// compression_methods
	if len(p) < 1 {
		return ""
	}
	compLen := int(p[0])
	if len(p) < 1+compLen {
		return ""
	}
	p = p[1+compLen:]
	// extensions
	if len(p) < 2 {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(p[:2]))
	p = p[2:]
	if extTotal < len(p) {
		p = p[:extTotal]
	}
	for len(p) >= 4 {
		extType := binary.BigEndian.Uint16(p[0:2])
		extLen := int(binary.BigEndian.Uint16(p[2:4]))
		p = p[4:]
		if len(p) < extLen {
			return ""
		}
		if extType == 0x0000 { // server_name
			ext := p[:extLen]
			if len(ext) < 2 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			ext = ext[2:]
			if listLen < len(ext) {
				ext = ext[:listLen]
			}
			for len(ext) >= 3 {
				nameType := ext[0]
				nameLen := int(binary.BigEndian.Uint16(ext[1:3]))
				ext = ext[3:]
				if len(ext) < nameLen {
					return ""
				}
				if nameType == 0 {
					return string(ext[:nameLen])
				}
				ext = ext[nameLen:]
			}
			return ""
		}
		p = p[extLen:]
	}
	return ""
}
