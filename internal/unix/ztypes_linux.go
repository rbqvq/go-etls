package unix

const (
	TLS_TX                 = 1
	TLS_RX                 = 2
	TLS_TX_ZEROCOPY_RO     = 3
	TLS_RX_EXPECT_NO_PAD   = 4
	TLS_TX_MAX_PAYLOAD_LEN = 5
)

const (
	TLS_CIPHER_AES_GCM_128              = 51
	TLS_CIPHER_AES_GCM_128_IV_SIZE      = 8
	TLS_CIPHER_AES_GCM_128_KEY_SIZE     = 16
	TLS_CIPHER_AES_GCM_128_SALT_SIZE    = 4
	TLS_CIPHER_AES_GCM_128_TAG_SIZE     = 16
	TLS_CIPHER_AES_GCM_128_REC_SEQ_SIZE = 8
)

const (
	TLS_CIPHER_AES_GCM_256              = 52
	TLS_CIPHER_AES_GCM_256_IV_SIZE      = 8
	TLS_CIPHER_AES_GCM_256_KEY_SIZE     = 32
	TLS_CIPHER_AES_GCM_256_SALT_SIZE    = 4
	TLS_CIPHER_AES_GCM_256_TAG_SIZE     = 16
	TLS_CIPHER_AES_GCM_256_REC_SEQ_SIZE = 8
)

const (
	TLS_CIPHER_AES_CCM_128              = 53
	TLS_CIPHER_AES_CCM_128_IV_SIZE      = 8
	TLS_CIPHER_AES_CCM_128_KEY_SIZE     = 16
	TLS_CIPHER_AES_CCM_128_SALT_SIZE    = 4
	TLS_CIPHER_AES_CCM_128_TAG_SIZE     = 16
	TLS_CIPHER_AES_CCM_128_REC_SEQ_SIZE = 8
)

const (
	TLS_CIPHER_CHACHA20_POLY1305              = 54
	TLS_CIPHER_CHACHA20_POLY1305_IV_SIZE      = 12
	TLS_CIPHER_CHACHA20_POLY1305_KEY_SIZE     = 32
	TLS_CIPHER_CHACHA20_POLY1305_SALT_SIZE    = 0
	TLS_CIPHER_CHACHA20_POLY1305_TAG_SIZE     = 16
	TLS_CIPHER_CHACHA20_POLY1305_REC_SEQ_SIZE = 8
)

const (
	TLS_CIPHER_SM4_GCM              = 55
	TLS_CIPHER_SM4_GCM_IV_SIZE      = 8
	TLS_CIPHER_SM4_GCM_KEY_SIZE     = 16
	TLS_CIPHER_SM4_GCM_SALT_SIZE    = 4
	TLS_CIPHER_SM4_GCM_TAG_SIZE     = 16
	TLS_CIPHER_SM4_GCM_REC_SEQ_SIZE = 8
)

const (
	TLS_CIPHER_SM4_CCM              = 56
	TLS_CIPHER_SM4_CCM_IV_SIZE      = 8
	TLS_CIPHER_SM4_CCM_KEY_SIZE     = 16
	TLS_CIPHER_SM4_CCM_SALT_SIZE    = 4
	TLS_CIPHER_SM4_CCM_TAG_SIZE     = 16
	TLS_CIPHER_SM4_CCM_REC_SEQ_SIZE = 8
)

const (
	TLS_CIPHER_ARIA_GCM_128              = 57
	TLS_CIPHER_ARIA_GCM_128_IV_SIZE      = 8
	TLS_CIPHER_ARIA_GCM_128_KEY_SIZE     = 16
	TLS_CIPHER_ARIA_GCM_128_SALT_SIZE    = 4
	TLS_CIPHER_ARIA_GCM_128_TAG_SIZE     = 16
	TLS_CIPHER_ARIA_GCM_128_REC_SEQ_SIZE = 8
)

const (
	TLS_CIPHER_ARIA_GCM_256              = 58
	TLS_CIPHER_ARIA_GCM_256_IV_SIZE      = 8
	TLS_CIPHER_ARIA_GCM_256_KEY_SIZE     = 32
	TLS_CIPHER_ARIA_GCM_256_SALT_SIZE    = 4
	TLS_CIPHER_ARIA_GCM_256_TAG_SIZE     = 16
	TLS_CIPHER_ARIA_GCM_256_REC_SEQ_SIZE = 8
)

const (
	TLS_SET_RECORD_TYPE = 1
	TLS_GET_RECORD_TYPE = 2
)

type TLS_CRYPTO_INFO struct {
	Version    uint16 // __u16 version
	CipherType uint16 // __u16 cipher_type
}

// tls12_crypto_info_aes_gcm_128
type TLS_CRYPTO_INFO_AES_GCM_128 struct {
	Info TLS_CRYPTO_INFO                           // struct tls_crypto_info info;
	IV   [TLS_CIPHER_AES_GCM_128_IV_SIZE]byte      // unsigned char iv[TLS_CIPHER_AES_GCM_128_IV_SIZE];
	Key  [TLS_CIPHER_AES_GCM_128_KEY_SIZE]byte     // unsigned char key[TLS_CIPHER_AES_GCM_128_KEY_SIZE];
	Salt [TLS_CIPHER_AES_GCM_128_SALT_SIZE]byte    // unsigned char salt[TLS_CIPHER_AES_GCM_128_SALT_SIZE];
	Seq  [TLS_CIPHER_AES_GCM_128_REC_SEQ_SIZE]byte // unsigned char seq[TLS_CIPHER_AES_GCM_128_REC_SEQ_SIZE];
}

// tls12_crypto_info_aes_gcm_256
type TLS_CRYPTO_INFO_AES_GCM_256 struct {
	Info TLS_CRYPTO_INFO                           // struct tls_crypto_info info;
	IV   [TLS_CIPHER_AES_GCM_256_IV_SIZE]byte      // unsigned char iv[TLS_CIPHER_AES_GCM_256_IV_SIZE];
	Key  [TLS_CIPHER_AES_GCM_256_KEY_SIZE]byte     // unsigned char key[TLS_CIPHER_AES_GCM_256_KEY_SIZE];
	Salt [TLS_CIPHER_AES_GCM_256_SALT_SIZE]byte    // unsigned char salt[TLS_CIPHER_AES_GCM_256_SALT_SIZE];
	Seq  [TLS_CIPHER_AES_GCM_256_REC_SEQ_SIZE]byte // unsigned char rec_seq[TLS_CIPHER_AES_GCM_256_REC_SEQ_SIZE];
}

// tls12_crypto_info_aes_ccm_128
type TLS_CRYPTO_INFO_AES_CCM_128 struct {
	Info TLS_CRYPTO_INFO                           // struct tls_crypto_info info;
	IV   [TLS_CIPHER_AES_CCM_128_IV_SIZE]byte      // unsigned char iv[TLS_CIPHER_AES_CCM_128_IV_SIZE];
	Key  [TLS_CIPHER_AES_CCM_128_KEY_SIZE]byte     // unsigned char key[TLS_CIPHER_AES_CCM_128_KEY_SIZE];
	Salt [TLS_CIPHER_AES_CCM_128_SALT_SIZE]byte    // unsigned char salt[TLS_CIPHER_AES_CCM_128_SALT_SIZE];
	Seq  [TLS_CIPHER_AES_CCM_128_REC_SEQ_SIZE]byte // unsigned char rec_seq[TLS_CIPHER_AES_CCM_128_REC_SEQ_SIZE];
}

// tls12_crypto_info_chacha20_poly1305
type TLS_CRYPTO_INFO_CHACHA20_POLY1305 struct {
	Info TLS_CRYPTO_INFO                                 // struct tls_crypto_info info;
	IV   [TLS_CIPHER_CHACHA20_POLY1305_IV_SIZE]byte      // unsigned char iv[TLS_CIPHER_CHACHA20_POLY1305_IV_SIZE];
	Key  [TLS_CIPHER_CHACHA20_POLY1305_KEY_SIZE]byte     // unsigned char key[TLS_CIPHER_CHACHA20_POLY1305_KEY_SIZE];
	Salt [TLS_CIPHER_CHACHA20_POLY1305_SALT_SIZE]byte    // unsigned char salt[TLS_CIPHER_CHACHA20_POLY1305_SALT_SIZE];
	Seq  [TLS_CIPHER_CHACHA20_POLY1305_REC_SEQ_SIZE]byte // unsigned char rec_seq[TLS_CIPHER_CHACHA20_POLY1305_REC_SEQ_SIZE];
}

// tls12_crypto_info_sm4_gcm
type TLS_CRYPTO_INFO_SM4_GCM struct {
	Info TLS_CRYPTO_INFO                       // struct tls_crypto_info info;
	IV   [TLS_CIPHER_SM4_GCM_IV_SIZE]byte      // unsigned char iv[TLS_CIPHER_SM4_GCM_IV_SIZE];
	Key  [TLS_CIPHER_SM4_GCM_KEY_SIZE]byte     // unsigned char key[TLS_CIPHER_SM4_GCM_KEY_SIZE];
	Salt [TLS_CIPHER_SM4_GCM_SALT_SIZE]byte    // unsigned char salt[TLS_CIPHER_SM4_GCM_SALT_SIZE];
	Seq  [TLS_CIPHER_SM4_GCM_REC_SEQ_SIZE]byte // unsigned char rec_seq[TLS_CIPHER_SM4_GCM_REC_SEQ_SIZE];
}

// tls12_crypto_info_sm4_ccm
type TLS_CRYPTO_INFO_SM4_CCM struct {
	Info TLS_CRYPTO_INFO                       // struct tls_crypto_info info;
	IV   [TLS_CIPHER_SM4_CCM_IV_SIZE]byte      // unsigned char iv[TLS_CIPHER_SM4_CCM_IV_SIZE];
	Key  [TLS_CIPHER_SM4_CCM_KEY_SIZE]byte     // unsigned char key[TLS_CIPHER_SM4_CCM_KEY_SIZE];
	Salt [TLS_CIPHER_SM4_CCM_SALT_SIZE]byte    // unsigned char salt[TLS_CIPHER_SM4_CCM_SALT_SIZE];
	Seq  [TLS_CIPHER_SM4_CCM_REC_SEQ_SIZE]byte // unsigned char rec_seq[TLS_CIPHER_SM4_CCM_REC_SEQ_SIZE];
}

// tls12_crypto_info_aria_gcm_128
type TLS_CRYPTO_INFO_ARIA_GCM_128 struct {
	Info TLS_CRYPTO_INFO                            // struct tls_crypto_info info;
	IV   [TLS_CIPHER_ARIA_GCM_128_IV_SIZE]byte      // unsigned char iv[TLS_CIPHER_ARIA_GCM_128_IV_SIZE];
	Key  [TLS_CIPHER_ARIA_GCM_128_KEY_SIZE]byte     // unsigned char key[TLS_CIPHER_ARIA_GCM_128_KEY_SIZE];
	Salt [TLS_CIPHER_ARIA_GCM_128_SALT_SIZE]byte    // unsigned char salt[TLS_CIPHER_ARIA_GCM_128_SALT_SIZE];
	Seq  [TLS_CIPHER_ARIA_GCM_128_REC_SEQ_SIZE]byte // unsigned char rec_seq[TLS_CIPHER_ARIA_GCM_128_REC_SEQ_SIZE];
}

// tls12_crypto_info_aria_gcm_256
type TLS_CRYPTO_INFO_ARIA_GCM_256 struct {
	Info TLS_CRYPTO_INFO                            // struct tls_crypto_info info;
	IV   [TLS_CIPHER_ARIA_GCM_256_IV_SIZE]byte      // unsigned char iv[TLS_CIPHER_ARIA_GCM_256_IV_SIZE];
	Key  [TLS_CIPHER_ARIA_GCM_256_KEY_SIZE]byte     // unsigned char key[TLS_CIPHER_ARIA_GCM_256_KEY_SIZE];
	Salt [TLS_CIPHER_ARIA_GCM_256_SALT_SIZE]byte    // unsigned char salt[TLS_CIPHER_ARIA_GCM_256_SALT_SIZE];
	Seq  [TLS_CIPHER_ARIA_GCM_256_REC_SEQ_SIZE]byte // unsigned char rec_seq[TLS_CIPHER_ARIA_GCM_256_REC_SEQ_SIZE];
}
