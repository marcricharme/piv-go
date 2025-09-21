// Copyright 2025
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package piv

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"fmt"
)

// ECDH performs a Diffie–Hellman key agreement using the private key in the
// given slot and the provided peer public key. The slot must contain an EC key
// on the same curve as peer (P-256, P-384, or X25519), otherwise an error is
// returned.
//
// The returned value is the raw ECDH shared secret (“Z”). Callers SHOULD run a
// KDF (e.g., HKDF-SHA-256) over Z with a domain-separated info string before
// using it as a KEK or session key.
func (yk *YubiKey) ECDH(slot Slot, peer *ecdh.PublicKey, auth KeyAuth) ([]byte, error) {
	// Determine PIN policy (copied from PrivateKey).
	pp := PINPolicyNever
	if _, ok := pinPolicyMap[auth.PINPolicy]; ok {
		pp = auth.PINPolicy
	} else if auth.PIN != "" || auth.PINPrompt != nil {
		policy, err := pinPolicy(yk, slot)
		if err != nil {
			return nil, err
		}
		pp = policy
	}

	switch peer.Curve() {
	case ecdh.X25519():
		// For X25519, use existing helper.
		return auth.do(yk, pp, func(tx *scTx) ([]byte, error) {
			return ykECDHX25519(tx, slot, peer, peer)
		})
	case ecdh.P256(), ecdh.P384():
		return ykECDH_NIST(yk, slot, peer, auth, pp)
	default:
		return nil, fmt.Errorf("unsupported ecdh curve: %v", peer.Curve())
	}
}

// ECDHUncompressed performs ECDH with an uncompressed SEC1 point
// (0x04 || X || Y). The curve is inferred from the length.
// Valid lengths are 65 (P-256) and 97 (P-384).
func (yk *YubiKey) ECDHUncompressed(slot Slot, peerUncompressed []byte, auth KeyAuth) ([]byte, error) {
	if len(peerUncompressed) == 65 && peerUncompressed[0] == 0x04 {
		pub, err := ecdh.P256().NewPublicKey(peerUncompressed)
		if err != nil {
			return nil, err
		}
		return yk.ECDH(slot, pub, auth)
	}
	if len(peerUncompressed) == 97 && peerUncompressed[0] == 0x04 {
		pub, err := ecdh.P384().NewPublicKey(peerUncompressed)
		if err != nil {
			return nil, err
		}
		return yk.ECDH(slot, pub, auth)
	}
	return nil, fmt.Errorf("invalid uncompressed point (len=%d)", len(peerUncompressed))
}

// ECPublicUncompressed returns the slot’s EC public key encoded as an
// uncompressed SEC1 point (0x04 || X || Y). If the slot does not hold an EC
// key (or no certificate/metadata is available), an error is returned.
func (yk *YubiKey) ECPublicUncompressed(slot Slot) ([]byte, error) {
	if supportsVersion(yk.version, 5, 3, 0) {
		ki, err := yk.KeyInfo(slot)
		if err == nil {
			if pub, ok := ki.PublicKey.(*ecdsa.PublicKey); ok {
				return elliptic.Marshal(pub.Curve, pub.X, pub.Y), nil
			}
			return nil, fmt.Errorf("slot %s does not contain an EC key", slot.String())
		}
	}
	cert, err := yk.Attest(slot)
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("slot %s does not contain an EC key", slot.String())
	}
	return elliptic.Marshal(pub.Curve, pub.X, pub.Y), nil
}

// ykECDH_NIST sends GENERAL AUTHENTICATE for NIST curves (P-256/P-384).
func ykECDH_NIST(yk *YubiKey, slot Slot, peer *ecdh.PublicKey, auth KeyAuth, pp PINPolicy) ([]byte, error) {
	msg := peer.Bytes()

	var alg byte
	switch peer.Curve() {
	case ecdh.P256():
		alg = algECCP256
	case ecdh.P384():
		alg = algECCP384
	default:
		return nil, fmt.Errorf("unsupported ecdh curve: %v", peer.Curve())
	}

	return auth.do(yk, pp, func(tx *scTx) ([]byte, error) {
		cmd := apdu{
			instruction: insAuthenticate,
			param1:      alg,
			param2:      byte(slot.Key),
			data: marshalASN1(0x7c,
				append([]byte{0x82, 0x00},
					marshalASN1(0x85, msg)...)),
		}
		resp, err := tx.Transmit(cmd)
		if err != nil {
			return nil, fmt.Errorf("command failed: %w", err)
		}
		sig, _, err := unmarshalASN1(resp, 1, 0x1c) // 0x7c
		if err != nil {
			return nil, fmt.Errorf("unmarshal response: %v", err)
		}
		shared, _, err := unmarshalASN1(sig, 2, 0x02) // 0x82
		if err != nil {
			return nil, fmt.Errorf("unmarshal response secret: %v", err)
		}
		return shared, nil
	})
}
