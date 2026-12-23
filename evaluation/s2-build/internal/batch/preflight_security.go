package batch

import "errors"

// ValidateReceiverConfiguration reuses the Receiver startup checks without
// opening stores, unwrapping data, publishing files or changing trust state.
func ValidateReceiverConfiguration(p *Plan, o SecurityOptions) error {
	if p == nil || p.Version != Version && p.Security == nil {
		return errors.New("missing Receiver batch security policy")
	}
	return validateReceiverSecurity(p, o)
}
