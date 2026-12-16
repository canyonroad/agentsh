//go:build darwin

package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestESFConnectWatchdog_FiresWhenExtensionNeverConnects(t *testing.T) {
	var warned atomic.Bool
	esfConnectWatchdog(context.Background(), "/tmp/agentsh-policysock.sock", func() int64 { return 0 }, &warned, time.Millisecond)
	if !warned.Load() {
		t.Fatal("expected connect warning flag when the extension never connected")
	}
}

func TestESFConnectWatchdog_SilentWhenExtensionConnected(t *testing.T) {
	var warned atomic.Bool
	esfConnectWatchdog(context.Background(), "/tmp/agentsh-policysock.sock", func() int64 { return 1 }, &warned, time.Millisecond)
	if warned.Load() {
		t.Fatal("unexpected connect warning flag after the extension connected")
	}
}

func TestESFConnectWatchdog_CanceledBeforeGrace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var warned atomic.Bool
	esfConnectWatchdog(ctx, "/tmp/agentsh-policysock.sock", func() int64 { return 0 }, &warned, time.Hour)
	if warned.Load() {
		t.Fatal("unexpected connect warning on a canceled context")
	}
}
