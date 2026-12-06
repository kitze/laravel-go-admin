# laravel-go-admin

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-admin.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-admin)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Admin tooling for Laravel for Go: session impersonation, user ban enforcement middleware, append-only audit logs, and redacted runtime diagnostics.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-admin
```

## Key Features

- Safe session impersonation with expiry timestamps, role-rank guards, and Inertia banner state helpers.
- User ban enforcement middleware with automatic expired-ban clearing and configurable exempt paths.
- Immutable append-only audit log with pluggable `AuditStore` (plus built-in in-memory store for tests).
- Redacted runtime diagnostics (`NewDiagnostics`) with database ping checks, uptime, and memory stats.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"github.com/kitze/laravel-go-admin"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			admin.New(func(c *admin.Config) {
				c.AppVersion = "1.0.0"
			}),
		},
	}
}

// Retrieve inside any handler:
// adm := admin.From(r)
```

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
