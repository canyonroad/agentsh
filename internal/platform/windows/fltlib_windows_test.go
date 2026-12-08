//go:build windows

package windows

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unsafe"
)

func TestFilterHeaderLayouts(t *testing.T) {
	if got := int(unsafe.Sizeof(FILTER_MESSAGE_HEADER{})); got != filterMessageHeaderSize {
		t.Fatalf("FILTER_MESSAGE_HEADER size = %d, want %d", got, filterMessageHeaderSize)
	}
	var reply FILTER_REPLY_HEADER
	if got := int(unsafe.Sizeof(reply)); got != filterReplyHeaderSize {
		t.Fatalf("FILTER_REPLY_HEADER size = %d, want %d", got, filterReplyHeaderSize)
	}
	if got := int(unsafe.Offsetof(reply.MessageId)); got != 8 {
		t.Fatalf("FILTER_REPLY_HEADER.MessageId offset = %d, want 8", got)
	}
}

func TestPrepareReceivedMessage_ReturnsPayloadLength(t *testing.T) {
	payload := make([]byte, 24)
	binary.LittleEndian.PutUint32(payload[0:4], MsgPing)
	binary.LittleEndian.PutUint32(payload[4:8], uint32(len(payload)))

	headerSize := int(unsafe.Sizeof(FILTER_MESSAGE_HEADER{}))
	message := make([]byte, headerSize+len(payload))
	copy(message[headerSize:], payload)

	var bytesReturned uint32
	prepareReceivedMessage(message, &bytesReturned)

	if bytesReturned != uint32(len(payload)) {
		t.Fatalf("bytesReturned = %d, want %d", bytesReturned, len(payload))
	}
	if !bytes.Equal(message[:bytesReturned], payload) {
		t.Fatal("received payload was not moved past FILTER_MESSAGE_HEADER")
	}
}
