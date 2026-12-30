"use client";

import * as React from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2Icon,
  CircleDashedIcon,
  FlaskConicalIcon,
  InfoIcon,
  ShieldAlertIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";
import type { FindingVerification, VerificationClaim, VerificationProofBasis, VerificationVerdict } from "@/lib/types";

const CLAIM_KIND: Record<VerificationClaim["kind"], string> = {
  defect_exists: t("Defect exists"),
  trigger_condition: t("Trigger condition"),
  entrypoint_reachable: t("Entry point reachable"),
  demonstrated_impact: t("Demonstrated impact"),
};

const VERDICT_META: Record<VerificationVerdict, { label: string; tone: string; Icon: typeof CheckCircle2Icon }> = {
  confirmed: {
    label: t("Confirmed"),
    tone: "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
    Icon: CheckCircle2Icon,
  },
  refuted: {
    label: t("Refuted"),
    tone: "border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300",
    Icon: XCircleIcon,
  },
  inconclusive: {
    label: t("Inconclusive"),
    tone: "border-slate-500/40 bg-slate-500/10 text-slate-700 dark:text-slate-300",
    Icon: CircleDashedIcon,
  },
  blocked: {
    label: t("Blocked"),
    tone: "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300",
    Icon: ShieldAlertIcon,
  },
};

const BASIS_LABEL: Record<VerificationProofBasis, string> = {
  none: t("No proof basis"),
  static_analysis: t("Static analysis"),
  cryptographic_check: t("Cryptographic check"),
  lab_execution: t("Laboratory execution"),
  independent_reproduction: t("Independent reproduction"),
};

const RUN_STATUS_LABEL = {
  queued: t("Queued"),
  running: t("Running"),
  completed: t("Completed"),
  failed: t("Failed"),
} as const;

const EVIDENCE_ROLE_LABEL = {
  supports: t("supports"),
  contradicts: t("contradicts"),
  context: t("context"),
} as const;

const CHECK_STATUS_LABEL = {
  passed: t("passed"),
  failed: t("failed"),
  skipped: t("skipped"),
} as const;

function ClaimCard({
  claim,
  verification,
  readOnly,
  onChanged,
}: {
  claim: VerificationClaim;
  verification: FindingVerification;
  readOnly: boolean;
  onChanged: (next: FindingVerification) => void;
}) {
  const [decision, setDecision] = React.useState<VerificationVerdict>("inconclusive");
  const [proofBasis, setProofBasis] = React.useState<VerificationProofBasis>("none");
  const [rationale, setRationale] = React.useState("");
  const [overrideOpen, setOverrideOpen] = React.useState(false);
  const evidenceByID = new Map(verification.evidence.map((item) => [item.id, item]));
  const canOverride = !!claim.machine_verdict && verification.runs[0]?.id === claim.machine_verdict.run_id;
  const linksByRole = {
    supports: claim.evidence.filter((link) => link.role === "supports"),
    contradicts: claim.evidence.filter((link) => link.role === "contradicts"),
    context: claim.evidence.filter((link) => link.role === "context"),
  };
  const effective = claim.effective_decision;
  const effectiveMeta = effective ? VERDICT_META[effective.verdict] : null;
  const EffectiveIcon = effectiveMeta?.Icon;
  const override = useMutation({
    mutationFn: () => {
      if (!claim.machine_verdict) throw new Error("Machine verdict is required");
      return api.decideFindingVerification(String(verification.finding_id), {
        claim_id: claim.id,
        run_id: claim.machine_verdict.run_id,
        decision,
        proof_basis: proofBasis,
        rationale,
      });
    },
    onSuccess: async () => {
      setOverrideOpen(false);
      setRationale("");
      toast.success(t("Verification decision recorded"));
      const next = await api.findingVerification(String(verification.finding_id));
      onChanged(next);
    },
    onError: (error) => toast.error(t("Decision failed: {error}", { error: error.message })),
  });

  return (
    <div className="space-y-3 rounded-lg border bg-card p-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 space-y-1">
          <Badge variant="outline">{CLAIM_KIND[claim.kind]}</Badge>
          <p className="font-medium text-sm leading-relaxed">{claim.statement}</p>
          {claim.conditions && (
            <p className="text-muted-foreground text-xs">
              {t("Condition: {conditions}", { conditions: claim.conditions })}
            </p>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {claim.stale && <Badge variant="destructive">{t("Stale")}</Badge>}
          {effective && effectiveMeta && EffectiveIcon ? (
            <>
              <Badge variant="outline" className={effectiveMeta.tone}>
                <EffectiveIcon className="size-3.5" />
                {effectiveMeta.label}
              </Badge>
              <Badge variant="outline">{BASIS_LABEL[effective.proof_basis]}</Badge>
            </>
          ) : (
            <Badge variant="outline">{t("Not verified")}</Badge>
          )}
        </div>
      </div>

      {claim.human_decision && (
        <Alert>
          <InfoIcon />
          <AlertDescription>
            <strong>{t("Operator decision")}:</strong> {VERDICT_META[claim.human_decision.decision].label} (
            {BASIS_LABEL[claim.human_decision.proof_basis]}) {t("by {name}", { name: claim.human_decision.actor.name })}
            . {claim.human_decision.rationale}
          </AlertDescription>
        </Alert>
      )}
      {claim.machine_verdict && (
        <div className="rounded bg-muted/50 p-2 text-xs leading-relaxed">
          <p className="font-medium">
            {t("Machine verdict")}: {VERDICT_META[claim.machine_verdict.verdict].label} ·{" "}
            {BASIS_LABEL[claim.machine_verdict.proof_basis]}
          </p>
          <p className="mt-1 whitespace-pre-wrap">{claim.machine_verdict.rationale}</p>
        </div>
      )}

      <div className="space-y-2">
        {(["supports", "contradicts", "context"] as const).map((role) =>
          linksByRole[role].length > 0 ? (
            <div key={role} className="space-y-1">
              <p className="font-medium text-muted-foreground text-xs uppercase">{EVIDENCE_ROLE_LABEL[role]}</p>
              {linksByRole[role].map((link) => {
                const evidence = evidenceByID.get(link.evidence_id);
                if (!evidence) return null;
                return (
                  <div key={`${link.evidence_id}-${role}`} className="rounded border px-2 py-1.5 text-xs">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-medium">{evidence.original_name}</span>
                      <Badge variant="outline">{evidence.kind}</Badge>
                      <Badge variant="outline">{BASIS_LABEL[evidence.proof_basis]}</Badge>
                      {evidence.sensitivity === "secret" && <Badge variant="destructive">{t("Secret")}</Badge>}
                    </div>
                    <p className="mt-1 text-muted-foreground">{evidence.description}</p>
                    <code className="mt-1 block truncate text-[11px] text-muted-foreground">
                      SHA-256 {evidence.sha256}
                    </code>
                    {evidence.checks?.map((check) => (
                      <div key={check.id} className="mt-1 text-muted-foreground">
                        <span
                          className={
                            check.status === "passed"
                              ? "text-emerald-700 dark:text-emerald-300"
                              : "text-rose-700 dark:text-rose-300"
                          }
                        >
                          {check.validator}: {CHECK_STATUS_LABEL[check.status]}
                        </span>{" "}
                        — {check.summary}
                      </div>
                    ))}
                  </div>
                );
              })}
            </div>
          ) : null,
        )}
      </div>

      {!readOnly && claim.machine_verdict && canOverride && (
        <div className="space-y-2 border-t pt-2">
          {!overrideOpen ? (
            <Button size="sm" variant="outline" onClick={() => setOverrideOpen(true)}>
              {t("Override machine decision")}
            </Button>
          ) : (
            <div className="space-y-2">
              <div className="flex flex-wrap gap-2">
                <select
                  aria-label={t("Operator decision")}
                  className="h-8 rounded-md border bg-background px-2 text-sm"
                  value={decision}
                  onChange={(event) => setDecision(event.target.value as VerificationVerdict)}
                >
                  {(Object.keys(VERDICT_META) as VerificationVerdict[]).map((value) => (
                    <option key={value} value={value}>
                      {VERDICT_META[value].label}
                    </option>
                  ))}
                </select>
                <select
                  aria-label={t("Proof basis")}
                  className="h-8 rounded-md border bg-background px-2 text-sm"
                  value={proofBasis}
                  onChange={(event) => setProofBasis(event.target.value as VerificationProofBasis)}
                >
                  {(Object.keys(BASIS_LABEL) as VerificationProofBasis[]).map((value) => (
                    <option key={value} value={value}>
                      {BASIS_LABEL[value]}
                    </option>
                  ))}
                </select>
                <Button size="sm" disabled={!rationale.trim() || override.isPending} onClick={() => override.mutate()}>
                  {override.isPending ? t("Saving…") : t("Record decision")}
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setOverrideOpen(false)}>
                  {t("Cancel")}
                </Button>
              </div>
              <textarea
                className="min-h-20 w-full rounded-md border bg-background px-2 py-1.5 text-sm"
                placeholder={t("Why are you changing the machine verdict?")}
                value={rationale}
                onChange={(event) => setRationale(event.target.value)}
              />
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function FindingVerificationPanel({ findingId, readOnly = false }: { findingId: string; readOnly?: boolean }) {
  const queryClient = useQueryClient();
  const key = queryKeys.findingVerification(findingId);
  const verification = useQuery({
    queryKey: key,
    queryFn: () => api.findingVerification(findingId),
    enabled: !!findingId,
    refetchInterval: (query) =>
      query.state.data?.runs.some((run) => run.status === "queued" || run.status === "running") ? 1500 : false,
  });
  const start = useMutation({
    mutationFn: () => api.startFindingVerification(findingId),
    onSuccess: () => {
      toast.success(t("Verification queued"));
      void queryClient.invalidateQueries({ queryKey: key });
    },
    onError: (error) => toast.error(t("Verification could not start: {error}", { error: error.message })),
  });
  const activeRun = verification.data?.runs.find((run) => run.status === "queued" || run.status === "running");
  const latestRun = verification.data?.runs[0];

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 font-semibold text-base">
            <FlaskConicalIcon className="size-4" />
            {t("Firmware verification")}
          </h2>
          <p className="mt-1 text-muted-foreground text-sm">
            {t("Claims are verified independently from the legacy HTTP annotation shown above.")}
          </p>
        </div>
        {!readOnly && verification.data && verification.data.claims.length > 0 && (
          <Button size="sm" disabled={!!activeRun || start.isPending} onClick={() => start.mutate()}>
            {activeRun ? t("Verification running…") : t("Start independent verification")}
          </Button>
        )}
      </CardHeader>
      <CardContent className="space-y-3">
        {verification.isError && (
          <Alert>
            <ShieldAlertIcon />
            <AlertDescription>
              {t("Verification unavailable: {error}", { error: verification.error.message })}
            </AlertDescription>
          </Alert>
        )}
        {latestRun?.status === "failed" && (
          <Alert>
            <ShieldAlertIcon />
            <AlertDescription>
              {t("The latest verification run failed: {error}", { error: latestRun.error || t("unknown error") })}
            </AlertDescription>
          </Alert>
        )}
        {verification.data && verification.data.runs.length > 0 && (
          <div className="space-y-1 rounded-lg border bg-muted/30 p-3">
            <p className="font-medium text-xs">{t("Verification")}</p>
            {verification.data.runs.map((run) => (
              <div key={run.id} className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-mono">{run.id.slice(0, 8)}</span>
                <Badge variant="outline">{RUN_STATUS_LABEL[run.status]}</Badge>
                <time className="text-muted-foreground" dateTime={run.created_at}>
                  {new Date(run.created_at).toLocaleString(intlLocale)}
                </time>
                {run.error && <span className="w-full text-rose-700 dark:text-rose-300">{run.error}</span>}
              </div>
            ))}
          </div>
        )}
        {verification.isPending && <p className="text-muted-foreground text-sm">{t("Loading…")}</p>}
        {verification.data?.claims.length === 0 && (
          <Alert>
            <InfoIcon />
            <AlertDescription>
              {t(
                "No firmware claims have been imported for this finding. Use the local verification evidence import command to add claims and immutable evidence.",
              )}
            </AlertDescription>
          </Alert>
        )}
        {verification.data?.claims.map((claim) => (
          <ClaimCard
            key={claim.id}
            claim={claim}
            verification={verification.data}
            readOnly={readOnly}
            onChanged={(next) => queryClient.setQueryData(key, next)}
          />
        ))}
      </CardContent>
    </Card>
  );
}
