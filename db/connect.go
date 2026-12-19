package db

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// =====================================================================
// MARTEX Connect (BYOS) store: provider connection preferences and policy.
//
// This store holds NO secrets. It records which official provider mechanism the
// user chose, the connection's eligibility/status, a non-secret account
// reference, the allowed workloads and an explicit budget — never a password,
// cookie, OAuth token or session credential (blueprint 8.2). Actual API keys
// live in llm_profiles. Connect fails closed: callers treat a missing or
// non-connected provider as unavailable rather than falling back silently.
// =====================================================================

// ErrProviderConnectionNotFound is returned when no row exists for a provider.
var ErrProviderConnectionNotFound = errors.New("provider connection not found")

// ProviderConnection is one provider's connection preference and policy. Every
// field is non-secret: reference is an account label, not a credential.
type ProviderConnection struct {
	ID               int64    `json:"id"`
	Provider         string   `json:"provider"`
	Mechanism        string   `json:"mechanism"`
	Status           string   `json:"status"`
	Eligibility      string   `json:"eligibility"`
	Reference        string   `json:"reference"`
	AllowedWorkloads []string `json:"allowed_workloads"`
	BudgetLimitCents *int64   `json:"budget_limit_cents,omitempty"` // nil = no explicit limit
	BudgetSpentCents int64    `json:"budget_spent_cents"`
	LastVerifiedAt   *string  `json:"last_verified_at,omitempty"`
	Notes            string   `json:"notes"`
	CreatedAt        string   `json:"created_at"`
	UpdatedAt        string   `json:"updated_at"`
}

// ConnectStore operates on the provider_connections table.
type ConnectStore struct{ db *DB }

// Connect returns the MARTEX Connect store.
func (d *DB) Connect() *ConnectStore { return &ConnectStore{db: d} }

const providerConnCols = `id, provider, mechanism, status, eligibility, reference, allowed_workloads, budget_limit_cents, budget_spent_cents, last_verified_at, notes, created_at, updated_at`

func scanProviderConnection(sc interface{ Scan(...any) error }) (ProviderConnection, error) {
	var c ProviderConnection
	var workloadsJSON []byte
	var limit sql.NullInt64
	var verified sql.NullString
	if err := sc.Scan(&c.ID, &c.Provider, &c.Mechanism, &c.Status, &c.Eligibility, &c.Reference,
		&workloadsJSON, &limit, &c.BudgetSpentCents, &verified, &c.Notes, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return c, err
	}
	if err := json.Unmarshal(workloadsJSON, &c.AllowedWorkloads); err != nil {
		return c, err
	}
	if limit.Valid {
		c.BudgetLimitCents = &limit.Int64
	}
	if verified.Valid {
		c.LastVerifiedAt = &verified.String
	}
	return c, nil
}

// SeedProvider inserts a provider's static policy (mechanism, eligibility,
// notes) once, idempotently, leaving any user edits intact on a repeat.
func (s *ConnectStore) SeedProvider(provider, mechanism, eligibility, notes string) (created bool, err error) {
	err = s.db.QueryRow(`
INSERT INTO provider_connections (provider, mechanism, eligibility, notes)
VALUES ($1, $2, $3, $4)
ON CONFLICT (provider) DO NOTHING
RETURNING id`, provider, mechanism, eligibility, notes).Scan(new(int64))
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil // already present
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// ListConnections returns every provider connection, ordered by provider.
func (s *ConnectStore) ListConnections() ([]ProviderConnection, error) {
	rows, err := s.db.Query(`SELECT ` + providerConnCols + ` FROM provider_connections ORDER BY provider`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProviderConnection
	for rows.Next() {
		c, err := scanProviderConnection(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetConnection returns one provider's connection, or ErrProviderConnectionNotFound.
func (s *ConnectStore) GetConnection(provider string) (*ProviderConnection, error) {
	c, err := scanProviderConnection(s.db.QueryRow(
		`SELECT `+providerConnCols+` FROM provider_connections WHERE provider = $1`, provider))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrProviderConnectionNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// UpdateConnection records the user-controlled connection preferences: status
// (connect/disconnect), the non-secret reference, allowed workloads and the
// budget limit (nil clears it). last_verified_at is stamped to now, since an
// update is a verification moment. Returns ErrProviderConnectionNotFound when no
// row exists for the provider. It never writes a secret.
func (s *ConnectStore) UpdateConnection(provider, status, reference string, allowedWorkloads []string, budgetLimitCents *int64) error {
	workloads, err := json.Marshal(allowedWorkloads)
	if err != nil {
		return err
	}
	if allowedWorkloads == nil {
		workloads = []byte("[]")
	}
	res, err := s.db.Exec(`
UPDATE provider_connections
SET status = $2, reference = $3, allowed_workloads = $4, budget_limit_cents = $5,
    last_verified_at = now(), updated_at = now()
WHERE provider = $1`, provider, status, reference, workloads, budgetLimitCents)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrProviderConnectionNotFound
	}
	return nil
}
