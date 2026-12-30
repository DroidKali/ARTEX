-- depends-on: 0051_verification_claims
ALTER TABLE verification_decisions
    ADD COLUMN IF NOT EXISTS proof_basis TEXT NOT NULL DEFAULT 'none'
    CHECK (proof_basis IN (
        'none','static_analysis','cryptographic_check','lab_execution','independent_reproduction'
    ));
