/*
Copyright 2027 Jake Kiernan.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Command reloadapp is a synthetic restart-only consumer. It reads PASSWORD
// once at process start and serves /healthz only when that value is present.
// PROBE_URL switches the process into an in-cluster availability probe.
package main

import (
	"fmt"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

func main() {
	if probeURL := os.Getenv("PROBE_URL"); probeURL != "" {
		runProbe(probeURL)
		return
	}
	if os.Getenv("PASSWORD") == "" {
		os.Exit(1)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	if err := http.ListenAndServe(":8080", mux); err != nil {
		os.Exit(1)
	}
}

func runProbe(target string) {
	var failed atomic.Int32
	var warmed atomic.Bool
	client := &http.Client{Timeout: 2 * time.Second}
	go func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for range ticker.C {
			resp, err := client.Get(target)
			ok := err == nil && resp.StatusCode == http.StatusOK
			if resp != nil {
				_ = resp.Body.Close()
			}
			if ok {
				warmed.Store(true)
				continue
			}
			// Ignore startup misses until the target has answered once.
			if warmed.Load() {
				failed.Add(1)
			}
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/ready", func(w http.ResponseWriter, _ *http.Request) {
		if !warmed.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/reset", func(w http.ResponseWriter, _ *http.Request) {
		failed.Store(0)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/failures", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "%d", failed.Load())
	})
	if err := http.ListenAndServe(":8080", mux); err != nil {
		os.Exit(1)
	}
}
