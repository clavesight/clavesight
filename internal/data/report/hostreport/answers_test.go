package hostreport

import (
	"encoding/json"
	"reflect"
	"testing"
)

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
