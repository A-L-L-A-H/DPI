package mitigation

// Mitigator defines the interface for different mitigation actions
type Mitigator interface {
	BlockIP(ip uint32) error
	UnblockIP(ip uint32) error
	Name() string
}
