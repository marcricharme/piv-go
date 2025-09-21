// ecdh_test.go
package piv

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
)

func TestYubiKeyECDH_P256(t *testing.T) {
	yk, close := newTestYubiKey(t)
	defer close()

	slot := SlotAuthentication
	key := Key{
		Algorithm:   AlgorithmEC256,
		TouchPolicy: TouchPolicyNever,
		PINPolicy:   PINPolicyNever,
	}
	pubKey, err := yk.GenerateKey(DefaultManagementKey, slot, key)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	pub, ok := pubKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("public key is not an ecdsa key")
	}
	pubECDH, err := pub.ECDH()
	if err != nil {
		t.Fatalf("converting pubkey to ECDH: %v", err)
	}

	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("cannot generate peer key: %v", err)
	}

	// Host view
	secretHost, err := peer.ECDH(pubECDH)
	if err != nil {
		t.Fatalf("peer ECDH failed: %v", err)
	}

	// Device view (new API)
	secretDev, err := yk.ECDH(slot, peer.PublicKey(), KeyAuth{})
	if err != nil {
		t.Fatalf("device ECDH failed: %v", err)
	}

	if !bytes.Equal(secretHost, secretDev) {
		t.Errorf("ECDH mismatch (host vs device)")
	}
}

func TestYubiKeyECDH_P384(t *testing.T) {
	yk, close := newTestYubiKey(t)
	defer close()
	testRequiresVersion(t, yk, version43)

	slot := SlotAuthentication
	key := Key{
		Algorithm:   AlgorithmEC384,
		TouchPolicy: TouchPolicyNever,
		PINPolicy:   PINPolicyNever,
	}
	pubKey, err := yk.GenerateKey(DefaultManagementKey, slot, key)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	pub, ok := pubKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("public key is not an ecdsa key")
	}
	pubECDH, err := pub.ECDH()
	if err != nil {
		t.Fatalf("converting pubkey to ECDH: %v", err)
	}

	peer, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("cannot generate peer key: %v", err)
	}

	secretHost, err := peer.ECDH(pubECDH)
	if err != nil {
		t.Fatalf("peer ECDH failed: %v", err)
	}
	secretDev, err := yk.ECDH(slot, peer.PublicKey(), KeyAuth{})
	if err != nil {
		t.Fatalf("device ECDH failed: %v", err)
	}
	if !bytes.Equal(secretHost, secretDev) {
		t.Errorf("ECDH mismatch (host vs device)")
	}
}

func TestYubiKeyECDH_X25519(t *testing.T) {
	yk, close := newTestYubiKey(t)
	defer close()
	testRequiresVersion(t, yk, version57)

	slot := SlotAuthentication
	key := Key{
		Algorithm:   AlgorithmX25519,
		TouchPolicy: TouchPolicyNever,
		PINPolicy:   PINPolicyNever,
	}
	pubKey, err := yk.GenerateKey(DefaultManagementKey, slot, key)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	cardPub, ok := pubKey.(*ecdh.PublicKey)
	if !ok {
		t.Fatalf("public key is not an ecdh key")
	}

	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("cannot generate peer key: %v", err)
	}

	// Device-side ECDH
	secretDev, err := yk.ECDH(slot, peer.PublicKey(), KeyAuth{})
	if err != nil {
		t.Fatalf("device ECDH failed: %v", err)
	}
	// Host-side ECDH
	secretHost, err := peer.ECDH(cardPub)
	if err != nil {
		t.Fatalf("peer ECDH failed: %v", err)
	}
	if !bytes.Equal(secretHost, secretDev) {
		t.Errorf("ECDH mismatch (host vs device)")
	}
}

func TestYubiKeyECDH_MismatchedCurve(t *testing.T) {
	yk, close := newTestYubiKey(t)
	defer close()

	// Card has P-256
	slot := SlotAuthentication
	key := Key{
		Algorithm:   AlgorithmEC256,
		TouchPolicy: TouchPolicyNever,
		PINPolicy:   PINPolicyNever,
	}
	if _, err := yk.GenerateKey(DefaultManagementKey, slot, key); err != nil {
		t.Fatalf("generating key: %v", err)
	}

	// Peer is P-384
	peer, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("cannot generate peer key: %v", err)
	}

	// Our ECDH API may return a generic APDU error rather than errMismatchingAlgorithms.
	if _, err := yk.ECDH(slot, peer.PublicKey(), KeyAuth{}); err == nil {
		t.Fatalf("expected error for curve mismatch, got nil")
	}
}

func TestYubiKeyECDHUncompressed_P256(t *testing.T) {
	yk, close := newTestYubiKey(t)
	defer close()

	slot := SlotAuthentication
	key := Key{
		Algorithm:   AlgorithmEC256,
		TouchPolicy: TouchPolicyNever,
		PINPolicy:   PINPolicyNever,
	}
	pubKey, err := yk.GenerateKey(DefaultManagementKey, slot, key)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	pub, ok := pubKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("public key is not an ecdsa key")
	}
	pubECDH, err := pub.ECDH()
	if err != nil {
		t.Fatalf("converting pubkey to ECDH: %v", err)
	}

	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("cannot generate peer key: %v", err)
	}
	peerUncompressed := peer.PublicKey().Bytes() // 0x04 || X || Y

	secretHost, err := peer.ECDH(pubECDH)
	if err != nil {
		t.Fatalf("peer ECDH failed: %v", err)
	}
	secretDev, err := yk.ECDHUncompressed(slot, peerUncompressed, KeyAuth{})
	if err != nil {
		t.Fatalf("device ECDHUncompressed failed: %v", err)
	}
	if !bytes.Equal(secretHost, secretDev) {
		t.Errorf("ECDH mismatch (host vs device)")
	}
}

func TestYubiKeyECDHUncompressed_P384(t *testing.T) {
	yk, close := newTestYubiKey(t)
	defer close()
	testRequiresVersion(t, yk, version43)

	slot := SlotAuthentication
	key := Key{
		Algorithm:   AlgorithmEC384,
		TouchPolicy: TouchPolicyNever,
		PINPolicy:   PINPolicyNever,
	}
	pubKey, err := yk.GenerateKey(DefaultManagementKey, slot, key)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	pub, ok := pubKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("public key is not an ecdsa key")
	}
	pubECDH, err := pub.ECDH()
	if err != nil {
		t.Fatalf("converting pubkey to ECDH: %v", err)
	}

	peer, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("cannot generate peer key: %v", err)
	}
	peerUncompressed := peer.PublicKey().Bytes()

	secretHost, err := peer.ECDH(pubECDH)
	if err != nil {
		t.Fatalf("peer ECDH failed: %v", err)
	}
	secretDev, err := yk.ECDHUncompressed(slot, peerUncompressed, KeyAuth{})
	if err != nil {
		t.Fatalf("device ECDHUncompressed failed: %v", err)
	}
	if !bytes.Equal(secretHost, secretDev) {
		t.Errorf("ECDH mismatch (host vs device)")
	}
}

func TestYubiKeyECDHUncompressed_InvalidInput(t *testing.T) {
	yk, close := newTestYubiKey(t)
	defer close()

	// wrong prefix
	if _, err := yk.ECDHUncompressed(SlotAuthentication, []byte{0x00, 1, 2}, KeyAuth{}); err == nil {
		t.Fatalf("expected error for bad prefix")
	}
	// wrong length (66, not 65/97)
	if _, err := yk.ECDHUncompressed(SlotAuthentication, make([]byte, 66), KeyAuth{}); err == nil {
		t.Fatalf("expected error for bad length")
	}
}

func TestYubiKeyECPublicUncompressed_P256(t *testing.T) {
	yk, close := newTestYubiKey(t)
	defer close()

	slot := SlotAuthentication
	key := Key{
		Algorithm:   AlgorithmEC256,
		TouchPolicy: TouchPolicyNever,
		PINPolicy:   PINPolicyNever,
	}
	pubKey, err := yk.GenerateKey(DefaultManagementKey, slot, key)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	pub, ok := pubKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("public key is not an ecdsa key")
	}

	got, err := yk.ECPublicUncompressed(slot)
	if err != nil {
		t.Fatalf("ECPublicUncompressed failed: %v", err)
	}

	want := elliptic.Marshal(pub.Curve, pub.X, pub.Y)
	if !bytes.Equal(got, want) {
		t.Errorf("uncompressed public mismatch")
	}
}

func TestYubiKeyECPublicUncompressed_P384(t *testing.T) {
	yk, close := newTestYubiKey(t)
	defer close()
	testRequiresVersion(t, yk, version43)

	slot := SlotAuthentication
	key := Key{
		Algorithm:   AlgorithmEC384,
		TouchPolicy: TouchPolicyNever,
		PINPolicy:   PINPolicyNever,
	}
	pubKey, err := yk.GenerateKey(DefaultManagementKey, slot, key)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	pub, ok := pubKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("public key is not an ecdsa key")
	}

	got, err := yk.ECPublicUncompressed(slot)
	if err != nil {
		t.Fatalf("ECPublicUncompressed failed: %v", err)
	}
	want := elliptic.Marshal(pub.Curve, pub.X, pub.Y)
	if !bytes.Equal(got, want) {
		t.Errorf("uncompressed public mismatch")
	}
}

func TestYubiKeyECPublicUncompressed_NonEC(t *testing.T) {
	yk, close := newTestYubiKey(t)
	defer close()

	slot := SlotAuthentication
	key := Key{
		Algorithm:   AlgorithmRSA1024, // Use RSA (non-EC) to be firmware-agnostic
		TouchPolicy: TouchPolicyNever,
		PINPolicy:   PINPolicyNever,
	}
	if _, err := yk.GenerateKey(DefaultManagementKey, slot, key); err != nil {
		t.Fatalf("generating key: %v", err)
	}

	if _, err := yk.ECPublicUncompressed(slot); err == nil {
		t.Fatalf("expected error for non-EC slot")
	}
}

func TestECDH_PINPrompt(t *testing.T) {
	tests := []struct {
		name   string
		policy PINPolicy
		want   int
	}{
		{"Never", PINPolicyNever, 0},
		{"Once", PINPolicyOnce, 1},
		{"Always", PINPolicyAlways, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			yk, close := newTestYubiKey(t)
			defer close()

			slot := SlotAuthentication
			k := Key{
				Algorithm:   AlgorithmEC256,
				PINPolicy:   tt.policy,
				TouchPolicy: TouchPolicyNever,
			}
			pubKey, err := yk.GenerateKey(DefaultManagementKey, slot, k)
			if err != nil {
				t.Fatalf("generating key on slot: %v", err)
			}
			pub, ok := pubKey.(*ecdsa.PublicKey)
			if !ok {
				t.Fatalf("public key is not an ecdsa key")
			}
			pubECDH, err := pub.ECDH()
			if err != nil {
				t.Fatalf("converting pubkey to ECDH: %v", err)
			}
			peer, err := ecdh.P256().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("cannot generate peer key: %v", err)
			}
			_ = pubECDH // only to ensure we don’t get optimized away; we just need a valid slot

			got := 0
			auth := KeyAuth{
				PINPrompt: func() (string, error) {
					got++
					return DefaultPIN, nil
				},
			}
			if !supportsAttestation(yk) {
				// Older keys: we must specify the policy explicitly.
				auth.PINPolicy = tt.policy
			}

			// Two ECDH operations to exercise policy caching.
			if _, err := yk.ECDH(slot, peer.PublicKey(), auth); err != nil {
				t.Fatalf("ECDH #1 failed: %v", err)
			}
			if _, err := yk.ECDH(slot, peer.PublicKey(), auth); err != nil {
				t.Fatalf("ECDH #2 failed: %v", err)
			}

			if got != tt.want {
				t.Errorf("PINPrompt called %d times, want %d", got, tt.want)
			}
		})
	}
}

func TestYubiKeyECDHUncompressed_CurveMismatch(t *testing.T) {
	yk, close := newTestYubiKey(t)
	defer close()

	// Card has P-256
	slot := SlotAuthentication
	key := Key{
		Algorithm:   AlgorithmEC256,
		TouchPolicy: TouchPolicyNever,
		PINPolicy:   PINPolicyNever,
	}
	if _, err := yk.GenerateKey(DefaultManagementKey, slot, key); err != nil {
		t.Fatalf("generating key: %v", err)
	}

	// Provide a P-384 uncompressed point to ECDHUncompressed
	peer, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("cannot generate peer key: %v", err)
	}
	if _, err := yk.ECDHUncompressed(slot, peer.PublicKey().Bytes(), KeyAuth{}); err == nil {
		t.Fatalf("expected error for curve mismatch")
	}
}

func TestYubiKeyECDH_X25519_Mismatch(t *testing.T) {
	yk, close := newTestYubiKey(t)
	defer close()
	testRequiresVersion(t, yk, version57)

	// Card has X25519
	slot := SlotAuthentication
	key := Key{
		Algorithm:   AlgorithmX25519,
		TouchPolicy: TouchPolicyNever,
		PINPolicy:   PINPolicyNever,
	}
	if _, err := yk.GenerateKey(DefaultManagementKey, slot, key); err != nil {
		t.Fatalf("generating key: %v", err)
	}

	// Peer is P-256 → expect error
	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("cannot generate peer key: %v", err)
	}
	// We don't assert a specific sentinel error because the implementation
	// may surface an APDU error rather than errMismatchingAlgorithms.
	if _, err := yk.ECDH(slot, peer.PublicKey(), KeyAuth{}); err == nil {
		t.Fatalf("expected error for curve mismatch (x25519 vs p256)")
	}
}

func TestYubiKeyECDHUncompressed_BadPrefixAndLen(t *testing.T) {
	yk, close := newTestYubiKey(t)
	defer close()

	badPrefix := []byte{0x05, 0x01, 0x02}
	if _, err := yk.ECDHUncompressed(SlotAuthentication, badPrefix, KeyAuth{}); err == nil {
		t.Fatalf("expected error for wrong SEC1 prefix")
	}

	badLen := make([]byte, 64) // neither 65 nor 97
	badLen[0] = 0x04
	if _, err := yk.ECDHUncompressed(SlotAuthentication, badLen, KeyAuth{}); err == nil {
		t.Fatalf("expected error for invalid SEC1 length")
	}
}

func TestYubiKeyECDH_PublicHelper_Interop(t *testing.T) {
	yk, close := newTestYubiKey(t)
	defer close()

	// Generate P-256 key and obtain uncompressed public via helper.
	slot := SlotAuthentication
	key := Key{
		Algorithm:   AlgorithmEC256,
		TouchPolicy: TouchPolicyNever,
		PINPolicy:   PINPolicyNever,
	}
	pubKey, err := yk.GenerateKey(DefaultManagementKey, slot, key)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	cardPub, ok := pubKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("public key is not ecdsa")
	}

	raw, err := yk.ECPublicUncompressed(slot)
	if err != nil {
		t.Fatalf("ECPublicUncompressed failed: %v", err)
	}
	want := elliptic.Marshal(cardPub.Curve, cardPub.X, cardPub.Y)
	if !bytes.Equal(raw, want) {
		t.Fatalf("ECPublicUncompressed bytes mismatch")
	}

	// Use helper output to run an ECDH with device.
	host, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate peer: %v", err)
	}
	secretDev, err := yk.ECDHUncompressed(slot, host.PublicKey().Bytes(), KeyAuth{})
	if err != nil {
		t.Fatalf("device ECDHUncompressed failed: %v", err)
	}

	cardPubECDH, err := cardPub.ECDH()
	if err != nil {
		t.Fatalf("to ECDH: %v", err)
	}
	secretHost, err := host.ECDH(cardPubECDH)
	if err != nil {
		t.Fatalf("host ECDH failed: %v", err)
	}

	if !bytes.Equal(secretHost, secretDev) {
		t.Fatalf("ECDH mismatch using helper public")
	}
}

// Optional: make sure errors propagate (don’t assert on a specific sentinel).
func TestYubiKeyECDH_ErrorPropagation_NoKeyInSlot(t *testing.T) {
	yk, close := newTestYubiKey(t)
	defer close()

	// No key generated in SlotSignature; attempt ECDH should fail.
	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("cannot generate peer key: %v", err)
	}
	if _, err := yk.ECDH(SlotSignature, peer.PublicKey(), KeyAuth{}); err == nil {
		t.Fatalf("expected error performing ECDH on empty slot")
	}
}

func TestYubiKeyECDH_ErrorPropagation_InvalidAuth(t *testing.T) {
	yk, close := newTestYubiKey(t)
	defer close()

	slot := SlotAuthentication
	k := Key{
		Algorithm:   AlgorithmEC256,
		PINPolicy:   PINPolicyAlways,
		TouchPolicy: TouchPolicyNever,
	}
	if _, err := yk.GenerateKey(DefaultManagementKey, slot, k); err != nil {
		t.Fatalf("generating key: %v", err)
	}

	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("cannot generate peer key: %v", err)
	}

	auth := KeyAuth{
		PINPrompt: func() (string, error) {
			return "", errors.New("test prompt failure")
		},
	}
	if _, err := yk.ECDH(slot, peer.PublicKey(), auth); err == nil {
		t.Fatalf("expected ECDH to fail when PINPrompt errors")
	}
}
