// Copyright © 2026 Axoflow
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package certreloader

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// Reloader serves the certificate in certFile and keyFile. It reloads both
// files when either changes, so a renewed certificate is served without a
// restart.
type Reloader struct {
	certFile, keyFile string

	mu                sync.Mutex
	certTime, keyTime time.Time
	cert              *tls.Certificate
	failure           string
}

func New(certFile, keyFile string) (*Reloader, error) {
	r := &Reloader{certFile: certFile, keyFile: keyFile}
	if err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// GetCertificate is a tls.Config.GetCertificate callback. If a reload fails,
// it keeps serving the previous certificate.
func (r *Reloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	failure := ""
	if err := r.reload(); err != nil {
		failure = err.Error()
	}
	// any client can open a handshake, so a failure that lasts is logged once, not per handshake
	if failure != "" && failure != r.failure {
		slog.Warn("failed to reload TLS certificate", "error", failure)
	}
	r.failure = failure

	return r.cert, nil
}

func (r *Reloader) reload() error {
	certInfo, err := os.Stat(r.certFile)
	if err != nil {
		return err
	}
	keyInfo, err := os.Stat(r.keyFile)
	if err != nil {
		return err
	}
	if certInfo.ModTime().Equal(r.certTime) && keyInfo.ModTime().Equal(r.keyTime) {
		return nil
	}
	// recorded before the load: a pair that does not load is read again when a file changes, not at every handshake
	r.certTime, r.keyTime = certInfo.ModTime(), keyInfo.ModTime()

	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return fmt.Errorf("load %s and %s: %w", r.certFile, r.keyFile, err)
	}
	r.cert = &cert

	return nil
}
