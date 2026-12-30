package verification

import (
	"bytes"
	"fmt"

	"golang.org/x/crypto/ssh"
)

type validatorDefinition struct {
	cryptographic bool
	inputs        []string
	evaluate      func(ImportCheck, map[string]loadedEvidence) checkResult
}

var validatorRegistry = map[Validator]validatorDefinition{
	ValidatorPrivateKeyCertificate: {
		cryptographic: true,
		inputs:        []string{"private_key", "certificate"},
		evaluate:      evaluatePrivateKeyCertificate,
	},
	ValidatorPrivateKeyAuthorized: {
		cryptographic: true,
		inputs:        []string{"private_key", "authorized_key"},
		evaluate:      evaluatePrivateKeyAuthorized,
	},
}

type checkResult struct {
	Validator Validator
	InputKeys []string
	Status    CheckStatus
	Summary   string
}

func validateCheck(check ImportCheck) error {
	definition, ok := validatorRegistry[check.Type]
	if !ok {
		return fmt.Errorf("unsupported verification check %q", check.Type)
	}
	if len(check.Inputs) != len(definition.inputs) {
		return fmt.Errorf("verification check %q requires inputs %v", check.Type, definition.inputs)
	}
	for _, role := range definition.inputs {
		if _, ok := check.Inputs[role]; !ok {
			return fmt.Errorf("verification check %q requires input %q", check.Type, role)
		}
	}
	return nil
}

func evaluateCheck(check ImportCheck, evidence map[string]loadedEvidence) checkResult {
	out := checkResult{Validator: check.Type, InputKeys: evidenceKeys(check.Inputs), Status: CheckFailed}
	definition, ok := validatorRegistry[check.Type]
	if !ok {
		out.Summary = "unsupported verification check"
		return out
	}
	if err := validateCheck(check); err != nil {
		out.InputKeys = nil
		out.Summary = err.Error()
		return out
	}
	normalized := ImportCheck{Type: check.Type, Inputs: make(map[string]string, len(definition.inputs))}
	for _, role := range definition.inputs {
		normalized.Inputs[role] = check.Inputs[role]
	}
	return definition.evaluate(normalized, evidence)
}

func evaluatePrivateKeyCertificate(check ImportCheck, evidence map[string]loadedEvidence) checkResult {
	out := checkResult{Validator: check.Type, InputKeys: evidenceKeys(check.Inputs), Status: CheckFailed}
	key, cert, ok := checkInputPair(check, evidence, "private_key", "certificate")
	if !ok {
		out.Summary = "required private key or certificate input is missing"
		return out
	}
	certKey, certFP, err := certificateKeyFingerprint(cert)
	if err != nil {
		out.Summary = "certificate could not be parsed"
		return out
	}
	keyFP, err := privateKeyFingerprint(key)
	if err != nil {
		out.Summary = "private key could not be parsed"
		return out
	}
	if bytes.Equal(certKey, keyFP.pkix) {
		out.Status = CheckPassed
		out.Summary = "private key matches certificate " + certFP
	} else {
		out.Summary = "private key does not match certificate " + certFP
	}
	return out
}

func evaluatePrivateKeyAuthorized(check ImportCheck, evidence map[string]loadedEvidence) checkResult {
	out := checkResult{Validator: check.Type, InputKeys: evidenceKeys(check.Inputs), Status: CheckFailed}
	key, authorized, ok := checkInputPair(check, evidence, "private_key", "authorized_key")
	if !ok {
		out.Summary = "required private key or authorized key input is missing"
		return out
	}
	derived, err := privateKeyFingerprint(key)
	if err != nil {
		out.Summary = "private key could not be parsed"
		return out
	}
	for len(bytes.TrimSpace(authorized)) > 0 {
		public, _, _, rest, err := ssh.ParseAuthorizedKey(authorized)
		if err != nil {
			break
		}
		if bytes.Equal(derived.ssh, public.Marshal()) {
			out.Status = CheckPassed
			out.Summary = "private key matches authorized key " + derived.friendly
			return out
		}
		authorized = rest
	}
	out.Summary = "private key does not match any authorized key"
	return out
}
