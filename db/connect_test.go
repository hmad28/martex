package db

import (
	"errors"
	"testing"
)

func TestProviderConnections(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	cs := d.Connect()

	// Seed is idempotent: first call creates, second is a no-op keeping edits.
	created, err := cs.SeedProvider("ollama", "local", "supported", "Local inference on owned machine")
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("first SeedProvider: created=false, want true")
	}
	defer d.Exec(`DELETE FROM provider_connections WHERE provider = $1`, "ollama")

	if created, err = cs.SeedProvider("ollama", "x", "x", "x"); err != nil || created {
		t.Fatalf("second SeedProvider: created=%v err=%v, want false/nil", created, err)
	}

	// Defaults: disconnected, no budget, no secret anywhere.
	c, err := cs.GetConnection("ollama")
	if err != nil {
		t.Fatal(err)
	}
	if c.Status != "disconnected" || c.Eligibility != "supported" || c.BudgetLimitCents != nil {
		t.Errorf("seeded defaults wrong: %+v", c)
	}
	if c.Mechanism != "local" { // seed preserved static policy
		t.Errorf("mechanism = %q", c.Mechanism)
	}

	// Update records user preferences (status, reference, workloads, budget).
	limit := int64(2500)
	if err := cs.UpdateConnection("ollama", "connected", "llama3@localhost",
		[]string{"research", "dev"}, &limit); err != nil {
		t.Fatal(err)
	}
	if c, err = cs.GetConnection("ollama"); err != nil {
		t.Fatal(err)
	}
	if c.Status != "connected" || c.Reference != "llama3@localhost" {
		t.Errorf("update not applied: %+v", c)
	}
	if c.BudgetLimitCents == nil || *c.BudgetLimitCents != 2500 {
		t.Errorf("budget not set: %v", c.BudgetLimitCents)
	}
	if len(c.AllowedWorkloads) != 2 || c.LastVerifiedAt == nil {
		t.Errorf("workloads/verified wrong: %+v", c)
	}

	// Clearing the budget (nil) is honored.
	if err := cs.UpdateConnection("ollama", "connected", "llama3@localhost", []string{"research"}, nil); err != nil {
		t.Fatal(err)
	}
	if c, err = cs.GetConnection("ollama"); err != nil || c.BudgetLimitCents != nil {
		t.Errorf("budget not cleared: %+v err=%v", c, err)
	}

	// List includes the seeded provider.
	all, err := cs.ListConnections()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) == 0 {
		t.Error("ListConnections empty")
	}

	// Unknown provider fails closed.
	if _, err := cs.GetConnection("nope"); !errors.Is(err, ErrProviderConnectionNotFound) {
		t.Errorf("GetConnection(unknown) = %v, want ErrProviderConnectionNotFound", err)
	}
	if err := cs.UpdateConnection("nope", "connected", "", nil, nil); !errors.Is(err, ErrProviderConnectionNotFound) {
		t.Errorf("UpdateConnection(unknown) = %v, want ErrProviderConnectionNotFound", err)
	}
}
