package broker

import "net/http"

// CloudSigner is the vendor-neutral open-source request signing extension point
// invoked by the broker before forwarding to an upstream API so agent containers
// remain strictly zero-credential.
type CloudSigner interface {
	Sign(req *http.Request) error
}

// CloudSignerFunc adapts an ordinary function to the CloudSigner interface.
type CloudSignerFunc func(req *http.Request) error

// Sign invokes f(req).
func (f CloudSignerFunc) Sign(req *http.Request) error {
	return f(req)
}
