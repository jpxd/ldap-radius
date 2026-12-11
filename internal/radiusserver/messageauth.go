package radiusserver

import (
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"errors"

	"layeh.com/radius"
	"layeh.com/radius/rfc2869"
)

const (
	headerLen = 20
	maLen     = 16
	maType    = byte(rfc2869.MessageAuthenticator_Type)
)

var (
	errMalformed  = errors.New("malformed packet")
	errDuplicate  = errors.New("multiple Message-Authenticator attributes")
	errBadMALen   = errors.New("invalid Message-Authenticator length")
	errBadMAValue = errors.New("invalid Message-Authenticator")
)

// findMessageAuthenticator returns the offset of the Message-Authenticator
// value within b, or -1 if the attribute is absent.
func findMessageAuthenticator(b []byte) (int, error) {
	if len(b) < headerLen {
		return -1, errMalformed
	}
	length := int(binary.BigEndian.Uint16(b[2:4]))
	if length < headerLen || length > len(b) {
		return -1, errMalformed
	}
	off := -1
	for i := headerLen; i < length; {
		if i+2 > length {
			return -1, errMalformed
		}
		l := int(b[i+1])
		if l < 2 || i+l > length {
			return -1, errMalformed
		}
		if b[i] == maType {
			if off != -1 {
				return -1, errDuplicate
			}
			if l != 2+maLen {
				return -1, errBadMALen
			}
			off = i + 2
		}
		i += l
	}
	return off, nil
}

// messageAuthenticator computes HMAC-MD5(secret, packet) where the
// Message-Authenticator value at off is zeroed and the authenticator field is
// replaced with auth (RFC 2869 §5.14, RFC 3579 §3.2).
func messageAuthenticator(b []byte, off int, auth [16]byte, secret []byte) []byte {
	length := int(binary.BigEndian.Uint16(b[2:4]))
	tmp := make([]byte, length)
	copy(tmp, b[:length])
	copy(tmp[4:headerLen], auth[:])
	clear(tmp[off : off+maLen])
	mac := hmac.New(md5.New, secret)
	mac.Write(tmp)
	return mac.Sum(nil)
}

// verifyMessageAuthenticator checks the Message-Authenticator of a packet.
// auth is the value to put in the authenticator field for the computation:
// the packet's own authenticator for requests, the request authenticator for
// responses. present is false if the packet carries no Message-Authenticator.
func verifyMessageAuthenticator(b []byte, auth [16]byte, secret []byte) (present bool, err error) {
	off, err := findMessageAuthenticator(b)
	if err != nil {
		return off >= 0, err
	}
	if off < 0 {
		return false, nil
	}
	want := messageAuthenticator(b, off, auth, secret)
	if !hmac.Equal(want, b[off:off+maLen]) {
		return true, errBadMAValue
	}
	return true, nil
}

// encodeResponse encodes resp (whose Authenticator must hold the request
// authenticator) with a Message-Authenticator as first attribute and a valid
// Response Authenticator.
func encodeResponse(resp *radius.Packet) ([]byte, error) {
	reqAuth := resp.Authenticator
	attrs := make(radius.Attributes, 0, len(resp.Attributes)+1)
	attrs = append(attrs, &radius.AVP{Type: rfc2869.MessageAuthenticator_Type, Attribute: make([]byte, maLen)})
	for _, a := range resp.Attributes {
		if a.Type != rfc2869.MessageAuthenticator_Type {
			attrs = append(attrs, a)
		}
	}
	p := *resp
	p.Attributes = attrs
	b, err := p.MarshalBinary() // authenticator field = request authenticator
	if err != nil {
		return nil, err
	}
	const off = headerLen + 2
	copy(b[off:off+maLen], messageAuthenticator(b, off, reqAuth, resp.Secret))

	h := md5.New()
	h.Write(b[:4])
	h.Write(reqAuth[:])
	h.Write(b[headerLen:])
	h.Write(resp.Secret)
	copy(b[4:headerLen], h.Sum(nil))
	return b, nil
}
