package hpke

// NewSenderWithSharedSecret returns a sending HPKE context for the provided
// KEM encapsulation key (i.e. the public key), using the ciphersuite defined by
// the combination of KEM, KDF, and AEAD. It behaves like NewSender, but also
// returns the raw KEM shared secret and the encapsulated key.
//
// The info parameter is additional public information that must match between
// sender and recipient. The returned enc ciphertext can be used to instantiate
// a matching receiving HPKE context with the corresponding KEM decapsulation
// key.
//
// sharedSecret is the raw KEM shared_secret defined in RFC 9180, Section 5.1.1,
// before any HPKE key-schedule derivation. It is not the AEAD key and not the
// exporter secret. Its only supported use is diagnostic logging, in particular
// the ECH_SECRET label defined in RFC 9850. For ECH, the client_random value
// accompanying that label MUST be the Outer ClientHello Random.
//
// WARNING: sharedSecret is raw key material. Anyone holding it can decrypt the
// HPKE messages protected by this context and may be able to attack protocols
// that rely on the derived exporter keys. Callers must treat it with the same
// care as TLS traffic secrets and must not log it outside a protected
// SSLKEYLOGFILE. The returned slice is owned by the caller and should be
// zeroed after use when practical.
func NewSenderWithSharedSecret(pk PublicKey, kdf KDF, aead AEAD, info []byte) (sharedSecret, enc []byte, s *Sender, err error) {
	sharedSecret, encapsulatedKey, err := pk.encap()
	if err != nil {
		return nil, nil, nil, err
	}
	context, err := newContext(sharedSecret, pk.KEM().ID(), kdf, aead, info)
	if err != nil {
		return nil, nil, nil, err
	}
	return sharedSecret, encapsulatedKey, &Sender{context}, nil
}

// NewRecipientWithSharedSecret returns a receiving HPKE context for the provided
// KEM decapsulation key (i.e. the secret key), using the ciphersuite defined by
// the combination of KEM, KDF, and AEAD. It behaves like NewRecipient, but also
// returns the raw KEM shared secret.
//
// The enc parameter must have been produced by a matching sending HPKE context
// with the corresponding KEM encapsulation key. The info parameter is
// additional public information that must match between sender and recipient.
//
// sharedSecret is the raw KEM shared_secret defined in RFC 9180, Section 5.1.1,
// before any HPKE key-schedule derivation. It is not the AEAD key and not the
// exporter secret. Its only supported use is diagnostic logging, in particular
// the ECH_SECRET label defined in RFC 9850. For ECH, the client_random value
// accompanying that label MUST be the Outer ClientHello Random.
//
// WARNING: sharedSecret is raw key material. Anyone holding it can decrypt the
// HPKE messages protected by this context and may be able to attack protocols
// that rely on the derived exporter keys. Callers must treat it with the same
// care as TLS traffic secrets and must not log it outside a protected
// SSLKEYLOGFILE. The returned slice is owned by the caller and should be
// zeroed after use when practical.
func NewRecipientWithSharedSecret(enc []byte, k PrivateKey, kdf KDF, aead AEAD, info []byte) (sharedSecret []byte, r *Recipient, err error) {
	sharedSecret, err = k.decap(enc)
	if err != nil {
		return nil, nil, err
	}
	context, err := newContext(sharedSecret, k.KEM().ID(), kdf, aead, info)
	if err != nil {
		return nil, nil, err
	}
	return sharedSecret, &Recipient{context}, nil
}
