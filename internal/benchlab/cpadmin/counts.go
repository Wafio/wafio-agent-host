package cpadmin

// MsgCount is how many messages of one kind arrived and their protobuf size.
type MsgCount struct {
	Count uint64 `json:"count"`
	Bytes uint64 `json:"bytes"`
}

// Counts is what the fake control plane has seen. Times are CLOCK_MONOTONIC
// nanoseconds, the same clock as internal/benchlab/clock.
type Counts struct {
	HelloNs         int64 `json:"hello_ns"`
	FirstStateAckNs int64 `json:"first_state_ack_ns"`

	// Messages by kind: "hello", "heartbeat" and "ack:<command id>".
	Messages map[string]MsgCount `json:"messages"`

	// Telemetry batches, after inflating. Resends are batches whose id came
	// before; Receipts are the receipts sent back.
	Batches     uint64            `json:"batches"`
	Resends     uint64            `json:"resends"`
	Receipts    uint64            `json:"receipts"`
	GzipBytes   uint64            `json:"gzip_bytes"`
	JSONBytes   uint64            `json:"json_bytes"`
	Firewall    uint64            `json:"firewall_events"`
	TraceEvents uint64            `json:"trace_events"`
	Enforcement uint64            `json:"enforcement"`
	ByType      map[string]uint64 `json:"trace_by_type"`

	// FilterState and FilterKeptBack are what the agent reports of its trace
	// forward filter in the status it sends every 30 s: "active" when it
	// applies the filter, and the events it kept back since it started because
	// the control plane would not have stored them. Both stay empty until a
	// status arrives.
	FilterState    string `json:"filter_state"`
	FilterKeptBack uint64 `json:"filter_kept_back"`

	// TCP bytes of the whole connection, TLS and HTTP/2 framing included.
	TCPIn  uint64 `json:"tcp_in"`
	TCPOut uint64 `json:"tcp_out"`

	// Acks of pushed bundles: command id to the time the ack arrived, and the
	// error text of those the agent refused.
	Acks      map[string]int64  `json:"acks"`
	AckErrors map[string]string `json:"ack_errors"`
}
