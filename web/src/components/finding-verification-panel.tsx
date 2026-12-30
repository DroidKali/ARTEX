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
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { FindingVerification, VerificationClaim, VerificationProofBasis, VerificationVerdict } from "@/lib/types";

const CLAIM_KIND: Record<VerificationClaim["kind"], string> = {
  defect_exists: "Defect exists",
  trigger_condition: "Trigger condition",
  entrypoint_reachable: "Entry point reachable",
  demonstrated_impact: "Demonstrated impact",
};

const VERDICT_LABEL: Record<VerificationVerdict, string> = {
  confirmed: "Confirmed",
  refuted: "Refuted",
  inconclusive: "Inconclusive",
  blocked: "Blocked",
};

const BASIS_LABEL: Record<VerificationProofBasis, string> = {
  none: "No proof basis",
  static_analysis: "Static analysis",
  cryptographic_check: "Cryptographic check",
  lab_execution: "Laboratory execution",
  independent_reproduction: "Independent reproduction",
};

function verdictTone(verdict: VerificationVerdict) {
  switch (verdict) {
    case "confirmed":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
    case "refuted":
      return "border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300";
    case "blocked":
      return "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    default:
      return "border-slate-500/40 bg-slate-500/10 text-slate-700 dark:text-slate-300";
  }
}

function verdictIcon(verdict: VerificationVerdict) {
  switch (verdict) {
    case "confirmed":
      return <CheckCircle2Icon className="size-3.5" />;
    case "refuted":
      return <XCircleIcon className="size-3.5" />;
    case "blocked":
      return <ShieldAlertIcon className="size-3.5" />;
    default:
      return <CircleDashedIcon className="size-3.5" />;
  }
}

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
  const [rationale, setRationale] = React.useState("");
  const [overrideOpen, setOverrideOpen] = React.useState(false);
  const evidenceByID = new Map(verification.evidence.map((item) => [item.id, item]));
  const linksByRole = {
    supports: claim.evidence.filter((link) => link.role === "supports"),
    contradicts: claim.evidence.filter((link) => link.role === "contradicts"),
    context: claim.evidence.filter((link) => link.role === "context"),
  };
  const effective = claim.human_decision
    ? { verdict: claim.human_decision.decision, basis: claim.machine_verdict?.proof_basis ?? "none" }
    : claim.machine_verdict
      ? { verdict: claim.machine_verdict.verdict, basis: claim.machine_verdict.proof_basis }
      : null;
  const override = useMutation({
    mutationFn: () => {
      if (!claim.machine_verdict) throw new Error("Machine verdict is required");
      return api.decideFindingVerification(String(verification.finding_id), {
        claim_id: claim.id,
        run_id: claim.machine_verdict.run_id,
        decision,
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
          {claim.conditions && <p className="text-muted-foreground text-xs">Condition: {claim.conditions}</p>}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {claim.stale && <Badge variant="destructive">Stale</Badge>}
          {effective ? (
            <>
              <Badge variant="outline" className={verdictTone(effective.verdict)}>
                {verdictIcon(effective.verdict)}
                {VERDICT_LABEL[effective.verdict]}
              </Badge>
              <Badge variant="outline">{BASIS_LABEL[effective.basis]}</Badge>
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
            <strong>{t("Operator decision")}:</strong> {VERDICT_LABEL[claim.human_decision.decision]} by{" "}
            {claim.human_decision.actor.name}. {claim.human_decision.rationale}
          </AlertDescription>
        </Alert>
      )}
      {claim.machine_verdict && (
        <div className="rounded bg-muted/50 p-2 text-xs leading-relaxed">
          <p className="font-medium">
            {t("Machine verdict")}: {VERDICT_LABEL[claim.machine_verdict.verdict]} ·{" "}
            {BASIS_LABEL[claim.machine_verdict.proof_basis]}
          </p>
          <p className="mt-1 whitespace-pre-wrap">{claim.machine_verdict.rationale}</p>
        </div>
      )}

      <div className="space-y-2">
        {(["supports", "contradicts", "context"] as const).map((role) =>
          linksByRole[role].length > 0 ? (
            <div key={role} className="space-y-1">
              <p className="font-medium text-muted-foreground text-xs uppercase">{role}</p>
              {linksByRole[role].map((link) => {
                const evidence = evidenceByID.get(link.evidence_id);
                if (!evidence) return null;
                return (
                  <div key={`${link.evidence_id}-${role}`} className="rounded border px-2 py-1.5 text-xs">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-medium">{evidence.original_name}</span>
                      <Badge variant="outline">{evidence.kind}</Badge>
                      <Badge variant="outline">{BASIS_LABEL[evidence.proof_basis]}</Badge>
                      {evidence.sensitivity === "secret" && <Badge variant="destructive">secret</Badge>}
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
                          {check.validator}: {check.status}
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

      {!readOnly && claim.machine_verdict && (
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
                  {(Object.keys(VERDICT_LABEL) as VerificationVerdict[]).map((value) => (
                    <option key={value} value={value}>
                      {VERDICT_LABEL[value]}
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
  const key = ["finding-verification", findingId] as const;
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
