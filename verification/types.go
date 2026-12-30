// Package verification owns firmware-oriented claims, immutable evidence and
// independent verification. It is deliberately separate from the legacy HTTP
// traffic proof flow.
package verification

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const PolicyVersion = "firmware-claims-v1"

type ClaimKind string

const (
	ClaimDefectExists       ClaimKind = "defect_exists"
	ClaimTriggerCondition   ClaimKind = "trigger_condition"
	ClaimEntrypointReach    ClaimKind = "entrypoint_reachable"
	ClaimDemonstratedImpact ClaimKind = "demonstrated_impact"
)

func (k ClaimKind) Valid() bool {
	switch k {
	case ClaimDefectExists, ClaimTriggerCondition, ClaimEntrypointReach, ClaimDemonstratedImpact:
		return true
	default:
		return false
	}
}

type Verdict string

const (
	VerdictConfirmed    Verdict = "confirmed"
	VerdictRefuted      Verdict = "refuted"
	VerdictInconclusive Verdict = "inconclusive"
	VerdictBlocked      Verdict = "blocked"
)

func (v Verdict) Valid() bool {
	switch v {
	case VerdictConfirmed, VerdictRefuted, VerdictInconclusive, VerdictBlocked:
		return true
	default:
		return false
	}
}

type ProofBasis string

const (
	BasisNone                    ProofBasis = "none"
	BasisStaticAnalysis          ProofBasis = "static_analysis"
	BasisCryptographicCheck      ProofBasis = "cryptographic_check"
	BasisLabExecution            ProofBasis = "lab_execution"
	BasisIndependentReproduction ProofBasis = "independent_reproduction"
)

func (b ProofBasis) ValidEvidence() bool {
	switch b {
	case BasisStaticAnalysis, BasisCryptographicCheck, BasisLabExecution:
		return true
	default:
		return false
	}
}

func (b ProofBasis) ValidVerdict() bool {
	return b == BasisNone || b.ValidEvidence() || b == BasisIndependentReproduction
}

type EvidenceKind string

const (
	EvidenceFile           EvidenceKind = "file_snapshot"
	EvidenceStatic         EvidenceKind = "static_analysis"
	EvidenceCryptoMaterial EvidenceKind = "cryptographic_material"
	EvidenceLabExecution   EvidenceKind = "lab_execution"
	EvidenceCommandOutput  EvidenceKind = "command_output"
	EvidenceConfiguration  EvidenceKind = "configuration"
	EvidenceControl        EvidenceKind = "control"
)

func (k EvidenceKind) Valid() bool {
	switch k {
	case EvidenceFile, EvidenceStatic, EvidenceCryptoMaterial, EvidenceLabExecution,
		EvidenceCommandOutput, EvidenceConfiguration, EvidenceControl:
		return true
	default:
		return false
	}
}

type EvidenceRole string

const (
	RoleSupports   EvidenceRole = "supports"
	RoleContradict EvidenceRole = "contradicts"
	RoleContext    EvidenceRole = "context"
)

func (r EvidenceRole) Valid() bool {
	return r == RoleSupports || r == RoleContradict || r == RoleContext
}

type Sensitivity string

const (
	SensitivityNormal Sensitivity = "normal"
	SensitivitySecret Sensitivity = "secret"
)

func (s Sensitivity) Valid() bool {
	return s == SensitivityNormal || s == SensitivitySecret
}

type RunStatus string

const (
	RunQueued    RunStatus = "queued"
	RunRunning   RunStatus = "running"
	RunCompleted RunStatus = "completed"
	RunFailed    RunStatus = "failed"
)

type Actor struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	UserID *int64 `json:"user_id,omitempty"`
}

const (
	ActorKindOperator = "operator"
	ActorKindLocalCLI = "local_cli"
)

func (a Actor) Validate() error {
	if strings.TrimSpace(a.Kind) == "" {
		return errors.New("actor kind is required")
	}
	if strings.TrimSpace(a.Name) == "" {
		return errors.New("actor name is required")
	}
	return nil
}

type Claim struct {
	ID         string    `json:"id"`
	LineageID  string    `json:"lineage_id"`
	FindingID  int64     `json:"finding_id"`
	Version    int       `json:"version"`
	Current    bool      `json:"current"`
	Kind       ClaimKind `json:"kind"`
	Statement  string    `json:"statement"`
	Conditions string    `json:"conditions,omitempty"`
	Actor      Actor     `json:"actor"`
	CreatedAt  time.Time `json:"created_at"`
}

type Check struct {
	ID          string    `json:"id"`
	EvidenceIDs []string  `json:"evidence_ids"`
	Validator   string    `json:"validator"`
	Status      string    `json:"status"`
	Summary     string    `json:"summary"`
	CreatedAt   time.Time `json:"created_at"`
}

type Evidence struct {
	ID           string       `json:"id"`
	FindingID    int64        `json:"finding_id"`
	SourceKey    string       `json:"source_key"`
	Kind         EvidenceKind `json:"kind"`
	ProofBasis   ProofBasis   `json:"proof_basis"`
	Description  string       `json:"description"`
	MediaType    string       `json:"media_type"`
	OriginalName string       `json:"original_name"`
	SizeBytes    int64        `json:"size_bytes"`
	SHA256       string       `json:"sha256"`
	Sensitivity  Sensitivity  `json:"sensitivity"`
	Actor        Actor        `json:"actor"`
	ImportedAt   time.Time    `json:"imported_at"`
	Checks       []Check      `json:"checks,omitempty"`
}

type EvidenceLink struct {
	EvidenceID string       `json:"evidence_id"`
	Role       EvidenceRole `json:"role"`
}

type MachineVerdict struct {
	ID          string     `json:"id"`
	RunID       string     `json:"run_id"`
	ClaimID     string     `json:"claim_id"`
	Verdict     Verdict    `json:"verdict"`
	ProofBasis  ProofBasis `json:"proof_basis"`
	Rationale   string     `json:"rationale"`
	EvidenceIDs []string   `json:"evidence_ids"`
	CreatedAt   time.Time  `json:"created_at"`
}

type HumanDecision struct {
	ID        string    `json:"id"`
	ClaimID   string    `json:"claim_id"`
	RunID     string    `json:"run_id"`
	Decision  Verdict   `json:"decision"`
	Rationale string    `json:"rationale"`
	Actor     Actor     `json:"actor"`
	CreatedAt time.Time `json:"created_at"`
}

type ClaimView struct {
	Claim
	Evidence       []EvidenceLink  `json:"evidence"`
	MachineVerdict *MachineVerdict `json:"machine_verdict,omitempty"`
	HumanDecision  *HumanDecision  `json:"human_decision,omitempty"`
	Stale          bool            `json:"stale"`
}

type Run struct {
	ID             string     `json:"id"`
	FindingID      int64      `json:"finding_id"`
	Status         RunStatus  `json:"status"`
	PolicyVersion  string     `json:"policy_version"`
	Model          string     `json:"model"`
	SnapshotSHA256 string     `json:"snapshot_sha256"`
	Actor          Actor      `json:"actor"`
	Error          string     `json:"error,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	StartedAt      *time.Time `json:"started_at,omitempty"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
}

type FindingVerification struct {
	FindingID int64       `json:"finding_id"`
	Policy    string      `json:"policy_version"`
	Claims    []ClaimView `json:"claims"`
	Evidence  []Evidence  `json:"evidence"`
	Runs      []Run       `json:"runs"`
}

func validateText(name, value string, max int) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("%s is required", name)
	}
	if len([]rune(value)) > max {
		return fmt.Errorf("%s exceeds %d characters", name, max)
	}
	return nil
}

func ValidateClaim(kind ClaimKind, statement, conditions string) error {
	if !kind.Valid() {
		return fmt.Errorf("invalid claim kind %q", kind)
	}
	if err := validateText("claim statement", statement, 4000); err != nil {
		return err
	}
	if len([]rune(conditions)) > 4000 {
		return errors.New("claim conditions exceed 4000 characters")
	}
	return nil
}
