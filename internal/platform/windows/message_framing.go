package windows

import "encoding/binary"

// FltLib prefixes received messages with FILTER_MESSAGE_HEADER and expects
// replies to start with FILTER_REPLY_HEADER. Both are 16 bytes on the
// supported Windows ABIs: a 32-bit status/length, four bytes of padding, and
// the 64-bit transport message ID.
const (
	filterMessageHeaderSize = 16
	filterReplyHeaderSize   = 16
)

func filterMessageID(message []byte) uint64 {
	if len(message) < filterMessageHeaderSize {
		return 0
	}
	return binary.LittleEndian.Uint64(message[8:filterMessageHeaderSize])
}

// frameFilterReply fills the transport header before an already-built
// application reply in buf[filterReplyHeaderSize:].
func frameFilterReply(buf []byte, payloadLen int, messageID uint64) []byte {
	if payloadLen < 0 || len(buf) < filterReplyHeaderSize+payloadLen {
		return nil
	}
	reply := buf[:filterReplyHeaderSize+payloadLen]
	binary.LittleEndian.PutUint32(reply[0:4], 0) // STATUS_SUCCESS
	binary.LittleEndian.PutUint32(reply[4:8], 0) // padding
	binary.LittleEndian.PutUint64(reply[8:filterReplyHeaderSize], messageID)
	return reply
}
