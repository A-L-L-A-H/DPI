package bgp

// No export policies needed — all routes are advertised to all peers.
// Communities (65535:100 for static, 65535:200 for dynamic) are still
// attached to routes for informational purposes, but no filtering is done.
