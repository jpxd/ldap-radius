package radiusserver

import (
	"bytes"
	"encoding/hex"
	"testing"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
)

// Vectors based on the RFC 2865 §7.1 example (secret "xyzzy5461"). The
// Message-Authenticator values were computed independently with Python's
// hmac module.
const (
	vecSecret = "xyzzy5461"
	// RFC 2865 §7.1 Access-Request.
	vecRequest = "010000380f403f9473978057bd83d5cb98f4227a01066e656d6f02120dbe708d93d413ce3196e43f782a0aee0406c0a80110050600000003"
	// Same request with a Message-Authenticator appended.
	vecRequestMA = "0100004a0f403f9473978057bd83d5cb98f4227a01066e656d6f02120dbe708d93d413ce3196e43f782a0aee0406c0a80110050600000003501263b78a6b9d2f149989fbf57ea21d194c"
	// RFC 2865 §7.1 Access-Accept attributes, with Message-Authenticator first.
	vecResponseMA = "02000038c13e8f5e21426df8a8fffcc5569ce9fc501204121386280130d5ef8ed8072ba8058d0606000000010f06000000000e06c0a80103"
	// RFC 2865 §7.1 Access-Accept attributes (Service-Type, Login-Service, Login-IP-Host).
	vecAcceptAttrs = "0606000000010f06000000000e06c0a80103"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyRequestMessageAuthenticator(t *testing.T) {
	secret := []byte(vecSecret)
	raw := mustHex(t, vecRequestMA)
	pkt, err := radius.Parse(raw, secret)
	if err != nil {
		t.Fatal(err)
	}
	if pw := rfc2865.UserPassword_GetString(pkt); pw != "arctangent" {
		t.Fatalf("vector sanity: password = %q", pw)
	}

	present, err := verifyMessageAuthenticator(raw, pkt.Authenticator, secret)
	if !present || err != nil {
		t.Fatalf("valid MA: present=%v err=%v", present, err)
	}

	if _, err := verifyMessageAuthenticator(raw, pkt.Authenticator, []byte("wrong")); err == nil {
		t.Fatal("wrong secret accepted")
	}

	tampered := bytes.Clone(raw)
	tampered[24] ^= 1 // flip a bit in User-Name
	if _, err := verifyMessageAuthenticator(tampered, pkt.Authenticator, secret); err == nil {
		t.Fatal("tampered packet accepted")
	}

	plain := mustHex(t, vecRequest)
	present, err = verifyMessageAuthenticator(plain, pkt.Authenticator, secret)
	if present || err != nil {
		t.Fatalf("no MA: present=%v err=%v", present, err)
	}

	// Two Message-Authenticators are rejected.
	dup := append(bytes.Clone(raw), raw[len(raw)-18:]...)
	dup[3] = byte(len(dup))
	if _, err := verifyMessageAuthenticator(dup, pkt.Authenticator, secret); err == nil {
		t.Fatal("duplicate MA accepted")
	}
}

func TestEncodeResponseKnownVector(t *testing.T) {
	secret := []byte(vecSecret)
	req, err := radius.Parse(mustHex(t, vecRequest), secret)
	if err != nil {
		t.Fatal(err)
	}
	resp := req.Response(radius.CodeAccessAccept)
	attrs, err := radius.ParseAttributes(mustHex(t, vecAcceptAttrs))
	if err != nil {
		t.Fatal(err)
	}
	resp.Attributes = attrs

	got, err := encodeResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(t, vecResponseMA); !bytes.Equal(got, want) {
		t.Fatalf("encoded response\n got %x\nwant %x", got, want)
	}
	if got[headerLen] != maType {
		t.Fatal("Message-Authenticator is not the first attribute")
	}
	if !radius.IsAuthenticResponse(got, mustHex(t, vecRequest), secret) {
		t.Fatal("response authenticator invalid")
	}
	present, err := verifyMessageAuthenticator(got, req.Authenticator, secret)
	if !present || err != nil {
		t.Fatalf("response MA: present=%v err=%v", present, err)
	}
}
