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

package rotation

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/provider"
)

// SQLPinger opens a database session with a newly issued credential.
type SQLPinger interface {
	Ping(ctx context.Context, dsn string) error
}

type pgxPinger struct{}

func (pgxPinger) Ping(ctx context.Context, dsn string) error {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return fmt.Errorf("sql canary open failed")
	}
	defer func() { _ = db.Close() }()
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("sql canary ping failed")
	}
	return nil
}

// Canary tests a newly issued credential before the target Secret is updated.
type Canary struct {
	SQL        SQLPinger
	HTTPClient *http.Client
}

// Verify runs the configured canary. A failure means the Secret must not change.
func (c *Canary) Verify(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, cred *provider.Credential) error {
	if cred == nil {
		return fmt.Errorf("canary credential is missing")
	}
	canaryType := policy.Spec.Canary.Type
	if canaryType == "" || canaryType == rotationv1alpha1.CanaryNone {
		return nil
	}

	timeout := policy.Spec.Canary.Timeout.Duration
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	switch canaryType {
	case rotationv1alpha1.CanaryMock:
		if policy.Spec.Provider.Mock != nil && policy.Spec.Provider.Mock.FailCanary {
			return fmt.Errorf("canary verification failed")
		}
		return nil
	case rotationv1alpha1.CanarySQL:
		return c.verifySQL(ctx, policy, cred)
	case rotationv1alpha1.CanaryHTTP:
		return c.verifyHTTP(ctx, policy, cred)
	default:
		return fmt.Errorf("unsupported canary type")
	}
}

func (c *Canary) verifySQL(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, cred *provider.Credential) error {
	cfg := policy.Spec.Canary.SQL
	if cfg == nil || cfg.Host == "" || cfg.Database == "" {
		return fmt.Errorf("sql canary is not configured")
	}
	port := cfg.Port
	if port == 0 {
		port = 5432
	}
	sslMode := cfg.SSLMode
	if sslMode == "" {
		sslMode = "require"
	}
	dsn := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(cred.Username, cred.Password),
		Host:   net.JoinHostPort(cfg.Host, strconv.Itoa(port)),
		Path:   "/" + cfg.Database,
	}
	q := dsn.Query()
	q.Set("sslmode", sslMode)
	dsn.RawQuery = q.Encode()

	pinger := c.SQL
	if pinger == nil {
		pinger = pgxPinger{}
	}
	if err := pinger.Ping(ctx, dsn.String()); err != nil {
		return fmt.Errorf("canary verification failed")
	}
	return nil
}

func (c *Canary) verifyHTTP(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, cred *provider.Credential) error {
	if policy.Spec.Canary.HTTP == nil || policy.Spec.Canary.HTTP.URL == "" {
		return fmt.Errorf("http canary is not configured")
	}
	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, policy.Spec.Canary.HTTP.URL, nil)
	if err != nil {
		return fmt.Errorf("http canary request is invalid")
	}
	if cred.Username != "" {
		req.SetBasicAuth(cred.Username, cred.Password)
	} else if cred.Password != "" {
		req.Header.Set("Authorization", "Bearer "+cred.Password)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("canary verification failed")
	}
	defer func() { _ = resp.Body.Close() }()

	expected := policy.Spec.Canary.HTTP.ExpectedStatus
	if expected == 0 {
		expected = http.StatusOK
	}
	if resp.StatusCode != expected {
		return fmt.Errorf("canary verification failed")
	}
	return nil
}
