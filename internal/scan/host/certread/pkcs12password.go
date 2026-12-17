package certread

// Opening the encrypted parts of a PKCS #12 keystore with a password the
// administrator has put in a server's own settings (see ReadKeystoreWithPassword).
// Only the certificates are wanted, so the keys, which stay encrypted, are
// counted and not opened. Two ways of encrypting are understood:
//
//   - PBES2 (PBKDF2 with SHA-1 or SHA-2, then AES-CBC), which Java 9 and
//     later and OpenSSL 3 use by default;
//   - PKCS #12's own method with SHA-1 and triple DES, which older Java and
//     OpenSSL used. The 40-bit RC2 method of the oldest files is not
//     understood, and such a file is reported as not read.
//
// A wrong password is told from a right one by the padding at the end of the
// decrypted text and by whether what is inside reads as the expected
// structure; the file's own MAC is not checked, as nothing here depends on
// the file being untouched.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
	"unicode/utf16"
)

// ErrWrongPassword means the password in a server's settings did not open
// the keystore.
var ErrWrongPassword = errors.New("the password in the server's settings does not open it")

// maxIterations is the most key-derivation rounds that are run. Ordinary
// files use up to a few hundred thousand; a file asking for more is not
// worth the time (it could be made to take hours).
const maxIterations = 5_000_000

var (
	oidPBES2          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidPBE3DES        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}
	oidAES128CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidHMACWithSHA1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACWithSHA224 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 8}
	oidHMACWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHMACWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}
)

// decryptWithPassword decrypts text that was encrypted as the
// AlgorithmIdentifier algorithm (the whole DER of it) says.
func decryptWithPassword(algorithm asn1.RawValue, text []byte, password string) ([]byte, error) {
	var identifier struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue
	}
	if _, err := asn1.Unmarshal(algorithm.FullBytes, &identifier); err != nil {
		return nil, err
	}
	switch {
	case identifier.Algorithm.Equal(oidPBES2):
		return decryptPBES2(identifier.Parameters.FullBytes, text, password)
	case identifier.Algorithm.Equal(oidPBE3DES):
		return decryptPKCS12Triple(identifier.Parameters.FullBytes, text, password)
	}
	return nil, fmt.Errorf("encrypted a way that is not understood (%s)", identifier.Algorithm)
}

// decryptPBES2 opens PBES2: a key made from the password by PBKDF2, then
// AES in CBC mode.
func decryptPBES2(parameters, text []byte, password string) ([]byte, error) {
	var p struct {
		KDF struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters struct {
				Salt       []byte
				Iterations int
				KeyLength  int           `asn1:"optional"`
				PRF        asn1.RawValue `asn1:"optional"`
			}
		}
		Scheme struct {
			Algorithm asn1.ObjectIdentifier
			IV        []byte
		}
	}
	if _, err := asn1.Unmarshal(parameters, &p); err != nil {
		return nil, err
	}
	if !p.KDF.Algorithm.Equal(oidPBKDF2) {
		return nil, fmt.Errorf("key derivation not understood (%s)", p.KDF.Algorithm)
	}
	var keyLength int
	switch {
	case p.Scheme.Algorithm.Equal(oidAES128CBC):
		keyLength = 16
	case p.Scheme.Algorithm.Equal(oidAES192CBC):
		keyLength = 24
	case p.Scheme.Algorithm.Equal(oidAES256CBC):
		keyLength = 32
	default:
		return nil, fmt.Errorf("cipher not understood (%s)", p.Scheme.Algorithm)
	}
	if n := p.KDF.Parameters.Iterations; n < 1 || n > maxIterations {
		return nil, errors.New("key derivation asks for an unreasonable number of rounds")
	}
	newHash := sha1.New
	if len(p.KDF.Parameters.PRF.FullBytes) > 0 {
		var prf struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		if _, err := asn1.Unmarshal(p.KDF.Parameters.PRF.FullBytes, &prf); err != nil {
			return nil, err
		}
		switch {
		case prf.Algorithm.Equal(oidHMACWithSHA1):
		case prf.Algorithm.Equal(oidHMACWithSHA224):
			newHash = sha256.New224
		case prf.Algorithm.Equal(oidHMACWithSHA256):
			newHash = sha256.New
		case prf.Algorithm.Equal(oidHMACWithSHA384):
			newHash = sha512.New384
		case prf.Algorithm.Equal(oidHMACWithSHA512):
			newHash = sha512.New
		default:
			return nil, fmt.Errorf("pseudo-random function not understood (%s)", prf.Algorithm)
		}
	}
	key, err := pbkdf2.Key(func() hash.Hash { return newHash() }, password, p.KDF.Parameters.Salt, p.KDF.Parameters.Iterations, keyLength)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cbcDecrypt(block, p.Scheme.IV, text)
}

// decryptPKCS12Triple opens PKCS #12's own "pbeWithSHA1And3-KeyTripleDES-CBC".
func decryptPKCS12Triple(parameters, text []byte, password string) ([]byte, error) {
	var p struct {
		Salt       []byte
		Iterations int
	}
	if _, err := asn1.Unmarshal(parameters, &p); err != nil {
		return nil, err
	}
	if p.Iterations < 1 || p.Iterations > maxIterations {
		return nil, errors.New("key derivation asks for an unreasonable number of rounds")
	}
	key := pkcs12Derive(p.Salt, password, p.Iterations, 1, 24) // 1: key
	iv := pkcs12Derive(p.Salt, password, p.Iterations, 2, 8)   // 2: initialisation vector
	block, err := des.NewTripleDESCipher(key)
	if err != nil {
		return nil, err
	}
	return cbcDecrypt(block, iv, text)
}

// cbcDecrypt decrypts in CBC mode and removes the padding. Bad padding
// gives ErrWrongPassword: it is how a wrong password usually shows.
func cbcDecrypt(block cipher.Block, iv, text []byte) ([]byte, error) {
	size := block.BlockSize()
	if len(iv) != size || len(text) == 0 || len(text)%size != 0 {
		return nil, errors.New("encrypted contents are not the shape expected")
	}
	plain := make([]byte, len(text))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, text)
	pad := int(plain[len(plain)-1])
	if pad < 1 || pad > size || pad > len(plain) {
		return nil, ErrWrongPassword
	}
	for _, b := range plain[len(plain)-pad:] {
		if int(b) != pad {
			return nil, ErrWrongPassword
		}
	}
	return plain[:len(plain)-pad], nil
}

// pkcs12Derive is the key derivation of RFC 7292 appendix B, with SHA-1: id
// says what the result is for (1 a key, 2 an initialisation vector, 3 a MAC
// key). The password is used as a UTF-16 big-endian text with a null at the
// end.
func pkcs12Derive(salt []byte, password string, iterations, id, length int) []byte {
	const u, v = 20, 64 // SHA-1's output size and block size
	units := utf16.Encode([]rune(password))
	var pw []byte
	for _, unit := range units {
		pw = append(pw, byte(unit>>8), byte(unit))
	}
	pw = append(pw, 0, 0)

	// fill repeats data to a whole number of blocks.
	fill := func(data []byte) []byte {
		if len(data) == 0 {
			return nil
		}
		out := make([]byte, v*((len(data)+v-1)/v))
		for i := range out {
			out[i] = data[i%len(data)]
		}
		return out
	}
	diversifier := make([]byte, v)
	for i := range diversifier {
		diversifier[i] = byte(id)
	}
	input := append(fill(salt), fill(pw)...)

	result := []byte{}
	for len(result) < length {
		h := sha1.New()
		h.Write(diversifier)
		h.Write(input)
		sum := h.Sum(nil)
		for i := 1; i < iterations; i++ {
			sum = sha1Sum(sum)
		}
		result = append(result, sum...)
		if len(result) >= length {
			break
		}
		// B is the hash repeated to a block; each block of the input
		// becomes (itself + B + 1) mod 2^512.
		b := make([]byte, v)
		for i := range b {
			b[i] = sum[i%u]
		}
		for start := 0; start < len(input); start += v {
			carry := 1
			for i := v - 1; i >= 0; i-- {
				carry += int(input[start+i]) + int(b[i])
				input[start+i] = byte(carry)
				carry >>= 8
			}
		}
	}
	return result[:length]
}

func sha1Sum(data []byte) []byte {
	sum := sha1.Sum(data)
	return sum[:]
}
