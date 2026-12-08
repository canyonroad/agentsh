package windows

import (
	"encoding/binary"
	"testing"
)

func TestFilterMessageID(t *testing.T) {
	buf := make([]byte, filterMessageHeaderSize)
	binary.LittleEndian.PutUint64(buf[8:16], 0x1122334455667788)
	if got := filterMessageID(buf); got != 0x1122334455667788 {
		t.Fatalf("filterMessageID = %#x, want %#x", got, uint64(0x1122334455667788))
	}
	if got := filterMessageID(buf[:8]); got != 0 {
		t.Fatalf("short header ID = %#x, want 0", got)
	}
}

func TestFrameFilterReply(t *testing.T) {
	payload := []byte("policy-response")
	buf := make([]byte, 64)
	copy(buf[filterReplyHeaderSize:], payload)

	reply := frameFilterReply(buf, len(payload), 0x1122334455667788)
	if reply == nil {
		t.Fatal("frameFilterReply returned nil")
	}
	if len(reply) != filterReplyHeaderSize+len(payload) {
		t.Fatalf("reply length = %d, want %d", len(reply), filterReplyHeaderSize+len(payload))
	}
	if status := binary.LittleEndian.Uint32(reply[0:4]); status != 0 {
		t.Fatalf("NTSTATUS = %#x, want STATUS_SUCCESS", status)
	}
	if id := binary.LittleEndian.Uint64(reply[8:16]); id != 0x1122334455667788 {
		t.Fatalf("MessageId = %#x", id)
	}
	for i, b := range payload {
		if reply[filterReplyHeaderSize+i] != b {
			t.Fatalf("payload byte %d = %#x, want %#x", i, reply[filterReplyHeaderSize+i], b)
		}
	}
	if got := frameFilterReply(make([]byte, filterReplyHeaderSize), 1, 1); got != nil {
		t.Fatal("short reply buffer must return nil")
	}
}
