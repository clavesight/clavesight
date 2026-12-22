package hostreport

import (
	"encoding/json"
	"reflect"
	"testing"
)

// TestEarlierAnswersAreRead: v0.4.0 and earlier saved a field for each answer.
func TestEarlierAnswersAreRead(t *testing.T) {
	var r PQReadiness
	err := json.Unmarshal([]byte(`{"tls":"partly","ssh":"yes","data_at_rest":"no","certificates":"no",
		"parts":[{"protocol":"TLS","what":"OpenSSL 3.0.13"}],"images":[{"name":"web","tls":"no","ssh":"none"}]}`), &r)
	if err != nil {
		t.Fatal(err)
	}
	want := NewAnswers(AnswerTLS, ReadyPartly, AnswerSSH, ReadyYes, AnswerDisk, ReadyNo, AnswerCertificate, ReadyNo)
	if !reflect.DeepEqual(r.Answers, want) {
		t.Errorf("got %+v, want %+v", r.Answers, want)
	}
	if len(r.Parts) != 1 || len(r.Images) != 1 || r.Images[0].Answers.Of(AnswerTLS) != ReadyNo || r.Images[0].Answers.Of(AnswerSSH) != ReadyNone {
		t.Errorf("parts or images are wrong: %+v", r)
	}
	if r.Answer(AnswerVPN) != "" {
		t.Errorf("VPN was not answered, but reads as %q", r.Answer(AnswerVPN))
	}
}

// TestAnswersRoundTrip: what is written now is read back the same, a topic
// this version does not know included.
func TestAnswersRoundTrip(t *testing.T) {
	r := PQReadiness{Answers: NewAnswers(AnswerTLS, ReadyYes, "Tinc", ReadyNo), Parts: []PQPart{}, Images: []ImageReadiness{}}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var read PQReadiness
	if err := json.Unmarshal(data, &read); err != nil || !reflect.DeepEqual(read, r) {
		t.Errorf("read back %+v (%v), want %+v", read, err, r)
	}
}
