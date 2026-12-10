package udppace

import (
	"testing"
	"time"
)

func TestPace(t *testing.T) {
	tests := []struct {
		roundTrip, resend, giveUp time.Duration
	}{
		{time.Millisecond, 500 * time.Millisecond, 1500 * time.Millisecond}, // nearby: the shortest waits
		{80 * time.Millisecond, 500 * time.Millisecond, 1500 * time.Millisecond},
		{200 * time.Millisecond, 800 * time.Millisecond, 2400 * time.Millisecond},
		{time.Second, time.Second, 3 * time.Second}, // far or slow: the longest
		{10 * time.Second, time.Second, 3 * time.Second},
	}
	for _, test := range tests {
		resend, giveUp := Pace(test.roundTrip)
		if resend != test.resend || giveUp != test.giveUp {
			t.Errorf("Pace(%v) = %v, %v; want %v, %v", test.roundTrip, resend, giveUp, test.resend, test.giveUp)
		}
	}
}
