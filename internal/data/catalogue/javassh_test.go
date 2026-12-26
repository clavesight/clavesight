package catalogue

import "testing"

// Each answer is one that was measured, or follows from what is not known.
func TestJavaSSHOffer(t *testing.T) {
	mlkem := []string{MLKEM}
	for _, c := range []struct {
		name, version string
		found         []string
		bouncyCastle  string
		want          Offer
	}{
		{JSch, "0.1.55", nil, "1.84", OfferNo},
		{JSch, "0.2.24", mlkem, "1.84", OfferNo}, // there, but not offered
		{JSch, "0.2.25", mlkem, "1.84", OfferYes},
		{JSch, "2.28.10", mlkem, "1.83", OfferUnknown}, // Java 24 would do
		{JSch, "2.28.10", mlkem, "", OfferUnknown},
		{JSch, "", nil, "1.84", OfferNo},
		{JSch, "", mlkem, "1.84", OfferUnknown},
		{MinaSSH, "2.12.1", nil, "1.84", OfferNo},
		{MinaSSH, "2.13.0", nil, "1.84", OfferYes},
		{MinaSSH, "2.21.0", mlkem, "1.78.1", OfferYes},
		{MinaSSH, "2.21.0", mlkem, "1.77", OfferNo},
		{MinaSSH, "2.21.0", mlkem, "", OfferUnknown},
		{MinaSSH, "3.0.0-M8", nil, "1.84", OfferYes},
		{MinaSSH, "", nil, "1.84", OfferUnknown},
		{SSHJ, "0.41.2", nil, "1.84", OfferNo},
		{SSHJ, "0.50.0", mlkem, "1.79", OfferYes},
		{SSHJ, "0.50.0", mlkem, "1.78.1", OfferNo},
		{SSHJ, "0.50.0", mlkem, "", OfferUnknown},
		{SSHJ, "", nil, "", OfferNo},
		{Trilead, "1.0.0-build222", nil, "1.84", OfferNo},
		{Ganymed, "262", nil, "", OfferNo},
	} {
		got, why := JavaSSHOffer(c.name, c.version, c.found, c.bouncyCastle)
		if got != c.want || why == "" || !IsJavaSSH(c.name) {
			t.Errorf("%s %s with %q: %v, %q", c.name, c.version, c.bouncyCastle, got, why)
		}
	}
	if IsJavaSSH(BouncyCastle) {
		t.Error("Bouncy Castle is no SSH library")
	}
}
