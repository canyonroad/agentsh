//go:build windows

package windows

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unsafe"
)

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
