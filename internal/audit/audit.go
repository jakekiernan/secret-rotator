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

package audit

import (
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

// Event is a compliance-oriented audit record. It never includes secret values.
type Event struct {
	Time         time.Time `json:"time"`
	RotationID   string    `json:"rotationID,omitempty"`
	Namespace    string    `json:"namespace"`
	Policy       string    `json:"policy"`
	Provider     string    `json:"provider"`
	Action       string    `json:"action"`
	Result       string    `json:"result"`
	CredentialID string    `json:"credentialID,omitempty"`
	Message      string    `json:"message,omitempty"`
}

// Logger writes JSON-lines audit events.
type Logger struct {
	mu sync.Mutex
	w  io.Writer
}

// New returns a logger that writes to w. A nil writer uses stdout.
func New(w io.Writer) *Logger {
	if w == nil {
		w = os.Stdout
	}
	return &Logger{w: w}
}

// Write emits one JSON object followed by a newline.
func (l *Logger) Write(event Event) {
	if l == nil {
		return
	}
	if event.Time.IsZero() {
		event.Time = time.Now().UTC()
	}
	payload, err := json.Marshal(event)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.w.Write(append(payload, '\n'))
}
