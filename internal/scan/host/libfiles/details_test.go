package libfiles

import "testing"

// TestDetailsFromFile checks the libraries whose post-quantum answer comes
// from the text inside the file: Mbed TLS and Botan.
func TestDetailsFromFile(t *testing.T) {
	_, prims, ok := detailsFromFile("Mbed TLS", []byte("plain mbed tls"))
	if !ok || len(prims) != 1 || prims[0] != primitiveMbedTLSNoPQ {
		t.Errorf("Mbed TLS without ML-KEM: got %v %v", prims, ok)
	}
	caps, prims, _ := detailsFromFile("Mbed TLS", []byte("x ML-KEM y"))
	if len(prims) != 1 || prims[0] != primitiveMbedTLSPQ || len(caps) != 1 || caps[0] != "ML-KEM" {
		t.Errorf("Mbed TLS with ML-KEM: got %v %v", caps, prims)
	}
	_, prims, _ = detailsFromFile("Botan", append([]byte("a"), botanMLKEMText...))
	if len(prims) != 1 || prims[0] != primitiveBotanPQ {
		t.Errorf("Botan with ML-KEM: got %v", prims)
	}
	_, prims, _ = detailsFromFile("Botan", []byte("nothing"))
	if len(prims) != 1 || prims[0] != primitiveBotanNoPQ {
		t.Errorf("Botan without ML-KEM: got %v", prims)
	}
	_, prims, _ = detailsFromFile("wolfSSL", []byte("wolfSSL 5.7.2"))
	if len(prims) != 1 || prims[0] != primitiveWolfSSLNoPQ {
		t.Errorf("wolfSSL without ML-KEM: got %v", prims)
	}
	_, prims, _ = detailsFromFile("wolfSSL", []byte("x wc_MlKemKey_Init y"))
	if len(prims) != 1 || prims[0] != primitiveWolfSSLPQ {
		t.Errorf("wolfSSL with ML-KEM: got %v", prims)
	}
	// Before 5.8.0: only the draft Kyber groups.
	_, prims, _ = detailsFromFile("wolfSSL", []byte("wolfSSL 5.7.6 wc_KyberKey_Init"))
	if len(prims) != 1 || prims[0] != primitiveWolfSSLNoPQ {
		t.Errorf("wolfSSL with draft Kyber only: got %v", prims)
	}
}
