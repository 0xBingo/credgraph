package credgraph

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Replacement is an opaque in-memory handle. Accidental formatting is redacted.
type Replacement struct {
	value       []byte
	distributed map[string]bool
	verified    map[string]bool
}

func (Replacement) String() string               { return "[REDACTED replacement]" }
func (Replacement) GoString() string             { return "[REDACTED replacement]" }
func (Replacement) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED replacement]"`), nil }

// Executor is deliberately separate from Reader. No shell, arbitrary URL or grant-update operation.
type Executor interface {
	Generate(context.Context, Action) (*Replacement, error)
	Distribute(context.Context, *Replacement, string) error
	Verify(context.Context, *Replacement, string) error
	RevokeOld(context.Context, *Replacement, Action) error
}

var ErrExecution = errors.New("synthetic execution failed; old credential retained unless revocation is recorded; stop and inspect the journal")
var ErrReplay = errors.New("execution journal or lock already exists; replay and recovery require operator review")

type SyntheticExecutor struct {
	FailAt                               string
	events                               []string
	oldActive                            bool
	expectedLocations, expectedConsumers int
}

func NewSyntheticExecutor(failAt string) *SyntheticExecutor {
	return &SyntheticExecutor{FailAt: failAt, oldActive: true}
}
func (s *SyntheticExecutor) Generate(ctx context.Context, a Action) (*Replacement, error) {
	s.events = append(s.events, "generate")
	if ctx.Err() != nil || s.FailAt == "generate" {
		return nil, ErrExecution
	}
	s.expectedLocations = len(a.Locations)
	s.expectedConsumers = len(a.Consumers)
	r := &Replacement{value: make([]byte, 32), distributed: map[string]bool{}, verified: map[string]bool{}}
	if _, e := rand.Read(r.value); e != nil {
		return nil, ErrExecution
	}
	return r, nil
}
func (s *SyntheticExecutor) Distribute(ctx context.Context, r *Replacement, location string) error {
	s.events = append(s.events, "distribute")
	if ctx.Err() != nil || s.FailAt == "distribute" || r == nil || len(r.value) != 32 || !validLocation(location) {
		return ErrExecution
	}
	// This is an in-memory simulation, not secret persistence or a production transport.
	r.distributed[location] = true
	return nil
}
func (s *SyntheticExecutor) Verify(ctx context.Context, r *Replacement, consumer string) error {
	s.events = append(s.events, "verify")
	if ctx.Err() != nil || s.FailAt == "verify" || r == nil || len(r.distributed) != s.expectedLocations {
		return ErrExecution
	}
	r.verified[consumer] = true
	return nil
}
func (s *SyntheticExecutor) RevokeOld(ctx context.Context, r *Replacement, a Action) error {
	s.events = append(s.events, "revoke_old")
	if ctx.Err() != nil || s.FailAt == "revoke" || r == nil || len(r.distributed) != s.expectedLocations || len(r.verified) != s.expectedConsumers || len(r.verified) == 0 {
		return ErrExecution
	}
	s.oldActive = false
	return nil
}

type Journal struct {
	PlanDigest       string   `json:"plan_digest"`
	Credential       string   `json:"credential"`
	Status           string   `json:"status"`
	Events           []string `json:"events"`
	OldActive        bool     `json:"old_active"`
	ReplacementState string   `json:"replacement_state"`
}

// Reconcile validates the complete plan BEFORE creating a journal or invoking an executor.
// A durable intent record precedes every operation. A crash/partial result blocks replay.
func Reconcile(ctx context.Context, c Config, r Report, p Plan, approval string, now time.Time, exec Executor, stateDir string) (Journal, error) {
	j := Journal{PlanDigest: p.Digest, Credential: p.Credential, Status: "denied", OldActive: true, ReplacementState: "absent", Events: []string{}}
	if e := ValidatePlan(c, r, p, approval, now); e != nil {
		return j, e
	}
	if e := secureDir(stateDir); e != nil {
		return j, e
	}
	lock, e := os.OpenFile(filepath.Join(stateDir, "execution.lock"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return j, ErrReplay
	}
	lock.Close()
	defer os.Remove(filepath.Join(stateDir, "execution.lock"))
	f, e := os.OpenFile(filepath.Join(stateDir, p.Credential+".json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return j, ErrReplay
	}
	defer f.Close()
	persist := func() error {
		b, e := json.MarshalIndent(j, "", "  ")
		if e != nil {
			return ErrExecution
		}
		if f.Truncate(0) != nil {
			return ErrExecution
		}
		if _, e = f.Seek(0, 0); e != nil {
			return ErrExecution
		}
		if _, e = f.Write(append(b, '\n')); e != nil {
			return ErrExecution
		}
		if f.Sync() != nil {
			return ErrExecution
		}
		return nil
	}
	j.Status = "running"
	if persist() != nil {
		return j, ErrExecution
	}
	// Sync the new journal's directory entry before external operations.
	d, e := os.Open(stateDir)
	if e != nil {
		return j, ErrExecution
	}
	e = d.Sync()
	d.Close()
	if e != nil {
		return j, ErrExecution
	}
	a := p.Actions[0]
	intent := func(event string) error { j.Events = append(j.Events, event+":intent"); return persist() }
	failed := func() (Journal, error) { j.Status = "failed_closed"; _ = persist(); return j, ErrExecution }
	if intent("generate") != nil {
		return failed()
	}
	replacement, e := exec.Generate(ctx, a)
	if e != nil || replacement == nil {
		return failed()
	}
	defer func() {
		for i := range replacement.value {
			replacement.value[i] = 0
		}
		replacement.value = nil
	}()
	j.ReplacementState = "generated"
	j.Events = append(j.Events, "generate:success")
	if persist() != nil {
		return failed()
	}
	for _, loc := range a.Locations {
		if intent("distribute:"+loc) != nil {
			return failed()
		}
		if exec.Distribute(ctx, replacement, loc) != nil {
			return failed()
		}
		j.ReplacementState = "partially_distributed"
		j.Events = append(j.Events, "distribute:"+loc+":success")
		if persist() != nil {
			return failed()
		}
	}
	j.ReplacementState = "distributed"
	if persist() != nil {
		return failed()
	}
	for _, consumer := range a.Consumers {
		if intent("verify:"+consumer) != nil {
			return failed()
		}
		if exec.Verify(ctx, replacement, consumer) != nil {
			return failed()
		}
		j.Events = append(j.Events, "verify:"+consumer+":success")
		if persist() != nil {
			return failed()
		}
	}
	j.ReplacementState = "verified"
	if persist() != nil {
		return failed()
	}
	if intent("revoke_old") != nil {
		return failed()
	}
	if exec.RevokeOld(ctx, replacement, a) != nil {
		return failed()
	}
	j.OldActive = false
	j.Status = "completed"
	j.Events = append(j.Events, "revoke_old:success")
	if persist() != nil {
		return j, ErrExecution
	}
	return j, nil
}
func secureDir(path string) error {
	abs, e := filepath.Abs(path)
	if e != nil {
		return ErrInput
	}
	p := string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(abs, string(filepath.Separator)), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		p = filepath.Join(p, part)
		st, e := os.Lstat(p)
		if os.IsNotExist(e) {
			if os.Mkdir(p, 0700) != nil {
				return ErrInput
			}
			continue
		}
		if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return ErrInput
		}
	}
	st, e := os.Stat(abs)
	if e != nil || st.Mode().Perm()&0077 != 0 {
		return errors.New("state directory must be private (mode 0700)")
	}
	return nil
}
